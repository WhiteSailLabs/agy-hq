package mobile

import (
	"fmt"
	"strings"
)

// Pure-Go stdlib ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1..7, up to 154 bytes)
// used by `hq mobile pair` to print a scannable terminal QR code with zero external dependencies (Gate H4-A).

type qrVersionSpec struct {
	version   int
	size      int
	dataBytes int // total data codewords at ECC Level L
	eccPerBlk int // ECC codewords per block
	numBlocks int // number of equal blocks (all V1..V7 ECC-L have 1 or 2 equal blocks)
	alignPos  []int
}

// ISO/IEC 18004 Table 7 & Table 9 for ECC Level L (Versions 1..7).
// All of V1..V7 at Level L have equal-sized blocks (1 block for V1..V5, 2 equal blocks for V6..V7)!
var qrSpecsL = []qrVersionSpec{
	{version: 1, size: 21, dataBytes: 19, eccPerBlk: 7, numBlocks: 1, alignPos: nil},
	{version: 2, size: 25, dataBytes: 34, eccPerBlk: 10, numBlocks: 1, alignPos: []int{6, 18}},
	{version: 3, size: 29, dataBytes: 55, eccPerBlk: 15, numBlocks: 1, alignPos: []int{6, 22}},
	{version: 4, size: 33, dataBytes: 80, eccPerBlk: 20, numBlocks: 1, alignPos: []int{6, 26}},
	{version: 5, size: 37, dataBytes: 108, eccPerBlk: 26, numBlocks: 1, alignPos: []int{6, 30}},
	{version: 6, size: 41, dataBytes: 136, eccPerBlk: 18, numBlocks: 2, alignPos: []int{6, 34}},
	{version: 7, size: 45, dataBytes: 156, eccPerBlk: 20, numBlocks: 2, alignPos: []int{6, 22, 38}},
}

// RenderTerminalQR encodes text into an ISO/IEC 18004 QR Code and returns a compact Unicode half-block string.
func RenderTerminalQR(text string) (string, error) {
	grid, err := EncodeQRMatrix(text)
	if err != nil {
		return "", err
	}
	n := len(grid)
	quiet := 2
	total := n + 2*quiet
	dark := func(r, c int) bool {
		gr, gc := r-quiet, c-quiet
		if gr < 0 || gr >= n || gc < 0 || gc >= n {
			return false
		}
		return grid[gr][gc]
	}
	// Render with white background / dark modules using inverted half-blocks for high contrast on dark terminals.
	var b strings.Builder
	for r := 0; r < total; r += 2 {
		for c := 0; c < total; c++ {
			topLight := !dark(r, c)
			botLight := true
			if r+1 < total {
				botLight = !dark(r+1, c)
			}
			switch {
			case topLight && botLight:
				b.WriteRune('█')
			case topLight && !botLight:
				b.WriteRune('▀')
			case !topLight && botLight:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// EncodeQRMatrix returns a boolean N×N QR code matrix (true = dark module) for UTF-8 text up to 154 bytes.
func EncodeQRMatrix(text string) ([][]bool, error) {
	payload := []byte(text)
	if len(payload) == 0 {
		return nil, fmt.Errorf("empty QR payload")
	}
	var spec *qrVersionSpec
	for i := range qrSpecsL {
		// Byte mode overhead: 4-bit mode + 8-bit count = 12 bits -> 2 bytes worst-case headroom.
		if len(payload)+2 <= qrSpecsL[i].dataBytes {
			spec = &qrSpecsL[i]
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("QR payload too long (%d bytes; max 154)", len(payload))
	}

	codewords := buildQRCodewords(payload, *spec)
	n := spec.size
	grid := make([][]bool, n)
	fnMask := make([][]bool, n)
	for i := 0; i < n; i++ {
		grid[i] = make([]bool, n)
		fnMask[i] = make([]bool, n)
	}

	setFn := func(r, c int, dark bool) {
		if r >= 0 && r < n && c >= 0 && c < n {
			grid[r][c] = dark
			fnMask[r][c] = true
		}
	}

	// 1. Finder patterns + separators at top-left, top-right, bottom-left.
	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= n || c < 0 || c >= n {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
						dark = true
					}
				}
				setFn(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, n-7)
	drawFinder(n-7, 0)

	// 2. Alignment patterns (Versions 2..7).
	for _, ar := range spec.alignPos {
		for _, ac := range spec.alignPos {
			if fnMask[ar][ac] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
					setFn(ar+dr, ac+dc, dark)
				}
			}
		}
	}

	// 3. Timing patterns.
	for i := 8; i < n-8; i++ {
		if !fnMask[6][i] {
			setFn(6, i, i%2 == 0)
		}
		if !fnMask[i][6] {
			setFn(i, 6, i%2 == 0)
		}
	}

	// 4. Reserve format info + dark module.
	setFn(n-8, 8, true)
	for i := 0; i < 9; i++ {
		if !fnMask[8][i] {
			setFn(8, i, false)
		}
		if !fnMask[i][8] {
			setFn(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFn(8, n-1-i, false)
		setFn(n-1-i, 8, false)
	}

	// 5. Version 7 version-information bits (18-bit BCH for V7 = 0x07C94).
	if spec.version == 7 {
		vBits := 0x07C94
		for i := 0; i < 18; i++ {
			bit := (vBits>>i)&1 == 1
			r := i / 3
			c := n - 11 + (i % 3)
			setFn(r, c, bit)
			setFn(c, r, bit)
		}
	}

	// 6. Place data bits in standard upward/downward 2-column zig-zag with Mask 0 ((r+c)%2 == 0).
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < n; step++ {
			r := step
			if upward {
				r = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if fnMask[r][c] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					cw := codewords[bitIdx/8]
					dark = ((cw >> (7 - (bitIdx % 8))) & 1) == 1
					bitIdx++
				}
				if (r+c)%2 == 0 {
					dark = !dark
				}
				grid[r][c] = dark
			}
		}
		upward = !upward
	}

	// 7. Write format info for ECC Level L (01) + Mask 0 (000) -> 15-bit BCH XOR 0x5412 = 0x77C4.
	const fmtLMask0 = 0x77C4
	formatBit := func(i int) bool { return ((fmtLMask0 >> i) & 1) == 1 }
	// Around top-left finder
	for i := 0; i <= 5; i++ {
		grid[8][i] = formatBit(14 - i)
	}
	grid[8][7] = formatBit(8)
	grid[8][8] = formatBit(7)
	grid[7][8] = formatBit(6)
	for i := 0; i <= 5; i++ {
		grid[5-i][8] = formatBit(5 - i)
	}
	// Bottom-left & top-right copies
	for i := 0; i < 7; i++ {
		grid[n-1-i][8] = formatBit(14 - i)
	}
	for i := 0; i < 8; i++ {
		grid[8][n-8+i] = formatBit(7 - i)
	}

	return grid, nil
}

func buildQRCodewords(payload []byte, spec qrVersionSpec) []byte {
	var bits []bool
	pushBits := func(val, width int) {
		for i := width - 1; i >= 0; i-- {
			bits = append(bits, ((val>>i)&1) == 1)
		}
	}
	pushBits(0b0100, 4)       // Byte mode indicator
	pushBits(len(payload), 8) // 8-bit length (V1..V9)
	for _, b := range payload {
		pushBits(int(b), 8)
	}
	capBits := spec.dataBytes * 8
	for i := 0; i < 4 && len(bits) < capBits; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	data := make([]byte, 0, spec.dataBytes)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v <<= 1
			if bits[i+j] {
				v |= 1
			}
		}
		data = append(data, v)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for pi := 0; len(data) < spec.dataBytes; pi++ {
		data = append(data, padBytes[pi%2])
	}

	blkSize := spec.dataBytes / spec.numBlocks
	gen := rsGeneratorPoly(spec.eccPerBlk)
	dataBlocks := make([][]byte, spec.numBlocks)
	eccBlocks := make([][]byte, spec.numBlocks)
	for b := 0; b < spec.numBlocks; b++ {
		db := data[b*blkSize : (b+1)*blkSize]
		dataBlocks[b] = db
		eccBlocks[b] = rsRemainder(db, gen)
	}

	out := make([]byte, 0, spec.dataBytes+spec.numBlocks*spec.eccPerBlk)
	for i := 0; i < blkSize; i++ {
		for b := 0; b < spec.numBlocks; b++ {
			out = append(out, dataBlocks[b][i])
		}
	}
	for i := 0; i < spec.eccPerBlk; i++ {
		for b := 0; b < spec.numBlocks; b++ {
			out = append(out, eccBlocks[b][i])
		}
	}
	return out
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		hi := z & 0x80
		z <<= 1
		if hi != 0 {
			z ^= 0x1d // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
		}
		if (y>>i)&1 != 0 {
			z ^= x
		}
	}
	return z
}

func rsGeneratorPoly(degree int) []byte {
	poly := make([]byte, degree)
	poly[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			poly[j] = gfMul(poly[j], root)
			if j+1 < degree {
				poly[j] ^= poly[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return poly
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i := range gen {
			rem[i] ^= gfMul(gen[i], factor)
		}
	}
	return rem
}
