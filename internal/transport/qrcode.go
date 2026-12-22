//go:build !js

package transport

import (
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level L, Versions 1-10).
// Zero external dependencies or CDNs.

type qrVersionSpec struct {
	version    int
	size       int
	align      []int
	ecPerBlock int
	blocksG1   int
	dataG1     int
	blocksG2   int
	dataG2     int
	verBits    uint32
}

var qrVersionsL = []qrVersionSpec{
	{1, 21, nil, 7, 1, 19, 0, 0, 0},
	{2, 25, []int{6, 18}, 10, 1, 34, 0, 0, 0},
	{3, 29, []int{6, 22}, 15, 1, 55, 0, 0, 0},
	{4, 33, []int{6, 26}, 20, 1, 80, 0, 0, 0},
	{5, 37, []int{6, 30}, 26, 1, 108, 0, 0, 0},
	{6, 41, []int{6, 34}, 18, 2, 68, 0, 0, 0},
	{7, 45, []int{6, 22, 38}, 20, 2, 78, 0, 0, 0x07C94},
	{8, 49, []int{6, 24, 42}, 24, 2, 97, 0, 0, 0x085BC},
	{9, 53, []int{6, 26, 46}, 30, 2, 116, 0, 0, 0x09A99},
	{10, 57, []int{6, 28, 50}, 18, 2, 68, 2, 69, 0x0A4D3},
}

// Precomputed ECC-L format information (15 bits, BCH(15,5) XOR 0x5412) for masks 0..7.
var qrFormatBitsL = [8]uint16{
	0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1D
		}
		b >>= 1
	}
	return p
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	root := byte(1)
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		for j, c := range poly {
			next[j] ^= c
			next[j+1] ^= gfMul(c, root)
		}
		poly = next
		root = gfMul(root, 2)
	}
	return poly
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for j := 0; j < ecLen; j++ {
			rem[j] ^= gfMul(gen[j+1], factor)
		}
	}
	return rem
}

type bitBuf struct {
	bits []bool
}

func (bb *bitBuf) appendBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		bb.bits = append(bb.bits, ((val>>i)&1) != 0)
	}
}

func selectQRVersion(payloadLen int) (qrVersionSpec, error) {
	for _, v := range qrVersionsL {
		totalData := v.blocksG1*v.dataG1 + v.blocksG2*v.dataG2
		// 4-bit mode + 8-bit (V1-V9) or 16-bit (V10) length + payload bytes.
		headerBits := 4 + 8
		if v.version >= 10 {
			headerBits = 4 + 16
		}
		if headerBits+payloadLen*8 <= totalData*8 {
			return v, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("qr: payload too long (%d bytes, max 271)", payloadLen)
}

func buildQRMatrix(text string) ([][]bool, error) {
	payload := []byte(text)
	spec, err := selectQRVersion(len(payload))
	if err != nil {
		return nil, err
	}

	totalData := spec.blocksG1*spec.dataG1 + spec.blocksG2*spec.dataG2
	var bb bitBuf
	bb.appendBits(0b0100, 4) // Byte mode
	if spec.version >= 10 {
		bb.appendBits(uint32(len(payload)), 16)
	} else {
		bb.appendBits(uint32(len(payload)), 8)
	}
	for _, b := range payload {
		bb.appendBits(uint32(b), 8)
	}
	// Terminator (up to 4 zero bits)
	capBits := totalData * 8
	term := capBits - len(bb.bits)
	if term > 4 {
		term = 4
	}
	if term > 0 {
		bb.appendBits(0, term)
	}
	// Pad to byte boundary
	if rem := len(bb.bits) % 8; rem != 0 {
		bb.appendBits(0, 8-rem)
	}
	// Convert to data codewords and pad with alternating 0xEC, 0x11
	dataCW := make([]byte, 0, totalData)
	for i := 0; i < len(bb.bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if bb.bits[i+j] {
				b |= 1
			}
		}
		dataCW = append(dataCW, b)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for idx := 0; len(dataCW) < totalData; idx++ {
		dataCW = append(dataCW, padBytes[idx&1])
	}

	// Split into RS blocks & compute EC codewords
	var dataBlocks [][]byte
	var ecBlocks [][]byte
	off := 0
	for i := 0; i < spec.blocksG1; i++ {
		blk := dataCW[off : off+spec.dataG1]
		off += spec.dataG1
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.blocksG2; i++ {
		blk := dataCW[off : off+spec.dataG2]
		off += spec.dataG2
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}

	// Interleave data codewords, then EC codewords
	maxDataLen := spec.dataG1
	if spec.dataG2 > maxDataLen {
		maxDataLen = spec.dataG2
	}
	interleaved := make([]byte, 0, totalData+(spec.blocksG1+spec.blocksG2)*spec.ecPerBlock)
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				interleaved = append(interleaved, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			interleaved = append(interleaved, blk[i])
		}
	}

	// Initialize module grid and function-pattern reservation mask
	n := spec.size
	modules := make([][]bool, n)
	isFunc := make([][]bool, n)
	for y := 0; y < n; y++ {
		modules[y] = make([]bool, n)
		isFunc[y] = make([]bool, n)
	}
	setFunc := func(x, y int, dark bool) {
		if x >= 0 && x < n && y >= 0 && y < n {
			modules[y][x] = dark
			isFunc[y][x] = true
		}
	}

	// Finder patterns + separators
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := dx
				if dist < 0 {
					dist = -dist
				}
				ad := dy
				if ad < 0 {
					ad = -ad
				}
				if ad > dist {
					dist = ad
				}
				dark := dist != 2 && dist != 4
				setFunc(cx+dx, cy+dy, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(n-4, 3)
	drawFinder(3, n-4)

	// Timing patterns
	for i := 0; i < n; i++ {
		if !isFunc[6][i] {
			setFunc(i, 6, i%2 == 0)
		}
		if !isFunc[i][6] {
			setFunc(6, i, i%2 == 0)
		}
	}

	// Alignment patterns
	for i, cy := range spec.align {
		for j, cx := range spec.align {
			if (i == 0 && j == 0) || (i == 0 && j == len(spec.align)-1) || (i == len(spec.align)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := dx
					if dist < 0 {
						dist = -dist
					}
					ad := dy
					if ad < 0 {
						ad = -ad
					}
					if ad > dist {
						dist = ad
					}
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format info modules + fixed dark module
	setFunc(8, n-8, true)
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(n-1-i, 8, false)
		if i < 7 {
			setFunc(8, n-1-i, false)
		}
	}

	// Version info (V7+)
	if spec.version >= 7 {
		for i := 0; i < 18; i++ {
			dark := ((spec.verBits >> i) & 1) != 0
			a := n - 11 + (i % 3)
			b := i / 3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}

	// Place interleaved bits in upward/downward 2-column zig-zag
	bitIdx := 0
	totalBits := len(interleaved) * 8
	upward := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < n; vert++ {
			y := vert
			if upward {
				y = n - 1 - vert
			}
			for j := 0; j < 2; j++ {
				x := right - j
				if isFunc[y][x] {
					continue
				}
				var dark bool
				if bitIdx < totalBits {
					dark = ((interleaved[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					bitIdx++
				}
				modules[y][x] = dark
			}
		}
		upward = !upward
	}

	// Choose best mask (0..7) by simplified dark-balance + run penalty
	bestMask := 0
	bestPenalty := 1 << 30
	for mask := 0; mask < 8; mask++ {
		applyMask(modules, isFunc, mask)
		writeFormatBits(modules, qrFormatBitsL[mask])
		p := qrPenalty(modules)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
		}
		applyMask(modules, isFunc, mask) // unapply
	}
	applyMask(modules, isFunc, bestMask)
	writeFormatBits(modules, qrFormatBitsL[bestMask])

	return modules, nil
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	default:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
}

func applyMask(modules, isFunc [][]bool, mask int) {
	n := len(modules)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if !isFunc[y][x] && maskBit(mask, x, y) {
				modules[y][x] = !modules[y][x]
			}
		}
	}
}

func writeFormatBits(modules [][]bool, bits uint16) {
	n := len(modules)
	for i := 0; i <= 5; i++ {
		modules[i][8] = ((bits >> i) & 1) != 0
	}
	modules[7][8] = ((bits >> 6) & 1) != 0
	modules[8][8] = ((bits >> 7) & 1) != 0
	modules[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		modules[8][14-i] = ((bits >> i) & 1) != 0
	}
	for i := 0; i < 8; i++ {
		modules[8][n-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		modules[n-15+i][8] = ((bits >> i) & 1) != 0
	}
}

func qrPenalty(modules [][]bool) int {
	n := len(modules)
	penalty := 0
	darkCount := 0
	for y := 0; y < n; y++ {
		run := 1
		if modules[y][0] {
			darkCount++
		}
		for x := 1; x < n; x++ {
			if modules[y][x] {
				darkCount++
			}
			if modules[y][x] == modules[y][x-1] {
				run++
				if run == 5 {
					penalty += 3
				} else if run > 5 {
					penalty++
				}
			} else {
				run = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		run := 1
		for y := 1; y < n; y++ {
			if modules[y][x] == modules[y-1][x] {
				run++
				if run == 5 {
					penalty += 3
				} else if run > 5 {
					penalty++
				}
			} else {
				run = 1
			}
		}
	}
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := modules[y][x]
			if c == modules[y][x+1] && c == modules[y+1][x] && c == modules[y+1][x+1] {
				penalty += 3
			}
		}
	}
	pct := (darkCount * 100) / (n * n)
	diff := pct - 50
	if diff < 0 {
		diff = -diff
	}
	penalty += (diff / 5) * 10
	return penalty
}

// EncodeQRSVG renders text as a self-contained crisp black-on-white SVG QR code
// with a 4-module quiet zone for instant mobile camera scanning.
func EncodeQRSVG(text string) (string, error) {
	modules, err := buildQRMatrix(text)
	if err != nil {
		return "", err
	}
	n := len(modules)
	quiet := 4
	dim := n + quiet*2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="220" height="220" shape-rendering="crispEdges">`, dim, dim)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if modules[y][x] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}
