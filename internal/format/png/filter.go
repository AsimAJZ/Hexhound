package png

const (
	filterNone    byte = 0
	filterSub     byte = 1
	filterUp      byte = 2
	filterAverage byte = 3
	filterPaeth   byte = 4
)

// unfilterRow reverses PNG scanline filtering in place on curr using prev
// (the previous reconstructed row, or all zeros for the first row of a pass).
// Returns false if filterType is outside 0..4.
func unfilterRow(filterType byte, curr, prev []byte, bpp int) bool {
	switch filterType {
	case filterNone:
		return true

	case filterSub:
		for i := bpp; i < len(curr); i++ {
			curr[i] += curr[i-bpp]
		}
		return true

	case filterUp:
		for i := range curr {
			curr[i] += prev[i]
		}
		return true

	case filterAverage:
		for i := 0; i < len(curr); i++ {
			var a int
			if i >= bpp {
				a = int(curr[i-bpp])
			}
			curr[i] += uint8((a + int(prev[i])) >> 1)
		}
		return true

	case filterPaeth:
		for i := 0; i < len(curr); i++ {
			var a, c uint8
			if i >= bpp {
				a = curr[i-bpp]
				c = prev[i-bpp]
			}
			curr[i] += paethPredictor(a, prev[i], c)
		}
		return true

	default:
		return false
	}
}

func paethPredictor(a, b, c uint8) uint8 {
	ai, bi, ci := int(a), int(b), int(c)
	p := ai + bi - ci
	pa := absInt(p - ai)
	pb := absInt(p - bi)
	pc := absInt(p - ci)
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
