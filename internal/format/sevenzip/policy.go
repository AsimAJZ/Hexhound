package sevenzip

const (
	// SignatureHeaderSize is the fixed byte length of the leading 7z
	// SignatureHeader (6-byte magic + 2-byte version + 24-byte StartHeader).
	SignatureHeaderSize int64 = 32

	// MaxNextHeaderBytes caps the byte size of the trailing NextHeader metadata
	// block (16 MiB) before HexHound reads it into memory.
	MaxNextHeaderBytes uint64 = 16 * 1024 * 1024

	// MaxFiles caps the maximum number of archived file entries parsed from a
	// 7z FilesInfo block.
	MaxFiles uint64 = 65536

	// MaxFolders caps the maximum number of compression folders parsed from a
	// 7z UnpackInfo block.
	MaxFolders uint64 = 4096

	// MaxCodersPerFolder caps the number of chained coders/filters allowed in a
	// single 7z folder.
	MaxCodersPerFolder uint64 = 16

	// MaxUncompressedBytes caps cumulative declared unpacked stream bytes across
	// all folders before flagging a decompression-bomb indicator (2 GiB).
	MaxUncompressedBytes uint64 = 2 * 1024 * 1024 * 1024

	// MaxCompressionRatio caps the aggregate declared unpacked-to-packed byte
	// ratio across non-trivial packed streams (100x).
	MaxCompressionRatio float64 = 100.0

	// MinCompressedBytesForRatio avoids false-positive ratio alerts on tiny
	// archives whose packed streams are smaller than 1 KiB.
	MinCompressedBytesForRatio uint64 = 1024

	// MaxSampleEntries bounds how many entry names are listed inside summarized
	// 7z findings.
	MaxSampleEntries int = 5

	// crcBufSize is the fixed scratch buffer size used when streaming CRC-32
	// verification over NextHeader bytes.
	crcBufSize = 32 * 1024
)
