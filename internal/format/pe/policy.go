package pe

const (
	// MaxSectionCount caps the number of PE sections HexHound will inspect.
	// Modern Windows PE loaders enforce a 96-section limit.
	MaxSectionCount uint16 = 96

	// MaxOptionalHeaderSize caps the COFF SizeOfOptionalHeader read (4 KiB).
	// Standard PE32 (224 B) and PE32+ (240 B) headers sit well below this bound.
	MaxOptionalHeaderSize uint16 = 4096

	// MinSectionBytesForEntropy skips tiny sections (< 4 KiB) whose byte
	// distributions can hit high entropy by chance.
	MinSectionBytesForEntropy uint64 = 4096

	// HighEntropyThreshold flags sections (>= MinSectionBytesForEntropy) whose
	// Shannon entropy exceeds 7.2 bits/byte (out of 8.0), a common indicator of
	// packing, compression, or encryption.
	HighEntropyThreshold float64 = 7.2

	// MaxEntropyScanPerSection bounds how many raw bytes are streamed per section
	// when computing Shannon entropy (16 MiB).
	MaxEntropyScanPerSection int64 = 16 * 1024 * 1024

	// MaxTotalEntropyScanBytes bounds cumulative section bytes streamed for
	// entropy calculation across an entire PE file (64 MiB).
	MaxTotalEntropyScanBytes int64 = 64 * 1024 * 1024

	// scanBufSize is the fixed scratch buffer used when streaming section bytes.
	scanBufSize = 32 * 1024
)
