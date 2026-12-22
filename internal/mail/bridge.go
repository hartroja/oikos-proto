//go:build !js

package mail

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hartroja/oikos-proto/internal/policy"
)

// FeedItem represents a normalized RSS 2.0 or Atom 1.0 entry pulled by the outbound-only bridge.
type FeedItem struct {
	ID      string
	Title   string
	Link    string
	Summary string
}

type rssDocument struct {
	Channel struct {
		Title string `xml:"title"`
		Items []struct {
			GUID        string `xml:"guid"`
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			Description string `xml:"description"`
		} `xml:"item"`
	} `xml:"channel"`
}

type atomDocument struct {
	Title   string `xml:"title"`
	Entries []struct {
		ID      string `xml:"id"`
		Title   string `xml:"title"`
		Summary string `xml:"summary"`
		Content string `xml:"content"`
		Link    struct {
			Href string `xml:"href,attr"`
		} `xml:"link"`
	} `xml:"entry"`
}

// ParseFeedXML parses standard RSS 2.0 or Atom 1.0 XML with zero external dependencies.
func ParseFeedXML(raw []byte) (string, []FeedItem, error) {
	var rss rssDocument
	if err := xml.Unmarshal(raw, &rss); err == nil && len(rss.Channel.Items) > 0 {
		items := make([]FeedItem, 0, len(rss.Channel.Items))
		for _, it := range rss.Channel.Items {
			id := strings.TrimSpace(it.GUID)
			if id == "" {
				id = strings.TrimSpace(it.Link)
			}
			if id == "" {
				id = strings.TrimSpace(it.Title)
			}
			items = append(items, FeedItem{
				ID:      id,
				Title:   strings.TrimSpace(it.Title),
				Link:    strings.TrimSpace(it.Link),
				Summary: strings.TrimSpace(it.Description),
			})
		}
		return strings.TrimSpace(rss.Channel.Title), items, nil
	}

	var atom atomDocument
	if err := xml.Unmarshal(raw, &atom); err == nil && len(atom.Entries) > 0 {
		items := make([]FeedItem, 0, len(atom.Entries))
		for _, e := range atom.Entries {
			summary := strings.TrimSpace(e.Summary)
			if summary == "" {
				summary = strings.TrimSpace(e.Content)
			}
			id := strings.TrimSpace(e.ID)
			if id == "" {
				id = strings.TrimSpace(e.Link.Href)
			}
			items = append(items, FeedItem{
				ID:      id,
				Title:   strings.TrimSpace(e.Title),
				Link:    strings.TrimSpace(e.Link.Href),
				Summary: summary,
			})
		}
		return strings.TrimSpace(atom.Title), items, nil
	}

	return "", nil, fmt.Errorf("mail: unrecognized or empty RSS/Atom feed")
}

// OutboundFeedBridge pulls allowlisted external RSS/Atom feeds outbound-only (zero inbound ports)
// and injects new items into porch_inbox.db through the normal MailboxToken & held_for_parent gate.
type OutboundFeedBridge struct {
	porch  *Porch
	client *http.Client

	mu   sync.Mutex
	seen map[string]bool
}

// NewOutboundFeedBridge constructs a quarantined outbound-only RSS/Atom ingress bridge.
func NewOutboundFeedBridge(porch *Porch, httpClient *http.Client) *OutboundFeedBridge {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &OutboundFeedBridge{
		porch:  porch,
		client: httpClient,
		seen:   make(map[string]bool),
	}
}

// PollFeed fetches feedURL outbound-only and delivers unseen items into porch_inbox.db for recipient.
func (b *OutboundFeedBridge) PollFeed(ctx context.Context, feedURL, recipient string, tok *policy.MailboxToken, now time.Time) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("mail: feed %s returned HTTP %d", feedURL, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return 0, err
	}
	_, items, err := ParseFeedXML(raw)
	if err != nil {
		return 0, err
	}

	delivered := 0
	for _, it := range items {
		key := feedURL + "::" + it.ID
		b.mu.Lock()
		already := b.seen[key]
		b.mu.Unlock()
		if already {
			continue
		}
		body := it.Summary
		if it.Link != "" {
			body = fmt.Sprintf("%s\n\nLink: %s", body, it.Link)
		}
		if _, err := b.porch.ReceiveEnvelope(ctx, tok, "rss-bridge:"+feedURL, IncomingEnvelope{
			Recipient:   recipient,
			Subject:     it.Title,
			ContentType: "text/plain; charset=utf-8",
			Body:        []byte(strings.TrimSpace(body)),
		}, now); err != nil {
			return delivered, err
		}
		b.mu.Lock()
		b.seen[key] = true
		b.mu.Unlock()
		delivered++
	}
	return delivered, nil
}
