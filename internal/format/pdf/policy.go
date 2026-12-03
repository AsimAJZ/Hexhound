package pdf

const (
	// HeaderSearchWindow is the leading byte window searched for the "%PDF-"
	// signature. Readers commonly accept "%PDF-" within the first 1024 bytes,
	// though any non-zero offset is flagged as prepended data (polyglot risk).
	HeaderSearchWindow int64 = 1024

	// TrailerSearchWindow is the trailing byte window searched from EOF for
	// the final "%%EOF" marker and preceding "startxref" offset (64 KiB).
	TrailerSearchWindow int64 = 64 * 1024

	// MaxScanBytes caps total PDF bytes streamed during body keyword and
	// active-content inspection (64 MiB).
	MaxScanBytes int64 = 64 * 1024 * 1024

	// MaxEOFMarkers caps how many "%%EOF" incremental-update markers are
	// expected before flagging an update-flood anomaly.
	MaxEOFMarkers int = 32

	// MaxSampleURLs bounds how many distinct /URI targets are listed inside
	// the summarized PDF URI finding to prevent log flooding on link-heavy docs.
	MaxSampleURLs int = 5

	// scanBufSize is the fixed scratch buffer size used when streaming PDF bytes.
	scanBufSize = 32 * 1024

	// scanOverlapBytes is the tail carry-over between adjacent streaming chunks
	// so tokens or URLs straddling a chunk boundary are still matched intact.
	scanOverlapBytes = 512
)
