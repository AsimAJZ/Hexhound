package png

type passSpec struct {
	xStart uint64
	yStart uint64
	xStep  uint64
	yStep  uint64
}

// adam7Passes defines the 7 interlacing passes per the PNG specification.
var adam7Passes = [7]passSpec{
	{xStart: 0, yStart: 0, xStep: 8, yStep: 8}, // Pass 1
	{xStart: 4, yStart: 0, xStep: 8, yStep: 8}, // Pass 2
	{xStart: 0, yStart: 4, xStep: 4, yStep: 8}, // Pass 3
	{xStart: 2, yStart: 0, xStep: 4, yStep: 4}, // Pass 4
	{xStart: 0, yStart: 2, xStep: 2, yStep: 4}, // Pass 5
	{xStart: 1, yStart: 0, xStep: 2, yStep: 2}, // Pass 6
	{xStart: 0, yStart: 1, xStep: 1, yStep: 2}, // Pass 7
}

// passLayout describes the pixel and byte dimensions of one PNG scan pass.
type passLayout struct {
	PassIndex int // 0 for non-interlaced; 1..7 for Adam7
	Width     uint64
	Height    uint64
	RowBytes  uint64 // filtered pixel payload bytes per row (excludes the 1 filter byte)
}

func (p passLayout) Empty() bool {
	return p.Width == 0 || p.Height == 0
}

func (p passLayout) ScanlineBytes() uint64 {
	if p.Empty() {
		return 0
	}
	return 1 + p.RowBytes
}

func passDim(total, start, step uint64) uint64 {
	if total <= start {
		return 0
	}
	return (total - start + step - 1) / step
}

func rowByteWidth(pixelWidth uint64, bitsPerPixel int) uint64 {
	return (pixelWidth*uint64(bitsPerPixel) + 7) / 8
}

// filterStride returns the PNG filter byte offset (bpp), which is max(1, bitsPerPixel/8).
func filterStride(bitsPerPixel int) int {
	bpp := bitsPerPixel / 8
	if bpp < 1 {
		return 1
	}
	return bpp
}

// buildPassLayouts returns the pass layouts and filter stride for a validated IHDR.
// Interlace 0 produces 1 pass; interlace 1 (Adam7) produces 7 passes (some may be empty).
func buildPassLayouts(hdr IHDR) (passes []passLayout, bpp int, maxScanline uint64) {
	channels, _ := channelsForColorType(hdr.ColorType)
	bitsPerPixel := channels * int(hdr.BitDepth)
	bpp = filterStride(bitsPerPixel)

	w := uint64(hdr.Width)
	h := uint64(hdr.Height)

	if hdr.Interlace == 0 {
		rb := rowByteWidth(w, bitsPerPixel)
		p := passLayout{
			PassIndex: 0,
			Width:     w,
			Height:    h,
			RowBytes:  rb,
		}
		return []passLayout{p}, bpp, p.ScanlineBytes()
	}

	passes = make([]passLayout, 0, len(adam7Passes))
	for i, spec := range adam7Passes {
		pw := passDim(w, spec.xStart, spec.xStep)
		ph := passDim(h, spec.yStart, spec.yStep)
		var rb uint64
		if pw > 0 && ph > 0 {
			rb = rowByteWidth(pw, bitsPerPixel)
		}
		p := passLayout{
			PassIndex: i + 1,
			Width:     pw,
			Height:    ph,
			RowBytes:  rb,
		}
		if sl := p.ScanlineBytes(); sl > maxScanline {
			maxScanline = sl
		}
		passes = append(passes, p)
	}
	return passes, bpp, maxScanline
}
