package png

const (
	// MaxIDATChunkSize caps a single IDAT chunk payload at 16 MiB (ADR 0023).
	MaxIDATChunkSize uint32 = 16 * 1024 * 1024

	// MaxTotalCompressedIDATSize caps concatenated compressed IDAT bytes at 64 MiB (ADR 0023).
	MaxTotalCompressedIDATSize int64 = 64 * 1024 * 1024

	// MaxDecompressedIDATSize caps decompressed IDAT output at 64 MiB (ADR 0023).
	MaxDecompressedIDATSize int64 = 64 * 1024 * 1024

	// MaxScanlineSize caps a single unfilter row buffer at 16 MiB (ADR 0023).
	MaxScanlineSize int64 = 16 * 1024 * 1024

	// MaxMetadataChunkSize caps a single ancillary metadata chunk payload buffered
	// for URL inspection at 1 MiB.
	MaxMetadataChunkSize uint32 = 1 * 1024 * 1024

	// MaxMetadataDecompressedSize caps zlib-decompressed zTXt/iTXt metadata at 2 MiB
	// to prevent metadata decompression bombs.
	MaxMetadataDecompressedSize int64 = 2 * 1024 * 1024

	// crcStreamBufSize is the fixed scratch buffer size used when streaming chunk CRCs.
	crcStreamBufSize = 32 * 1024
)
