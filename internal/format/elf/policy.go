package elf

const (
	// MinELFHeaderSize is the fixed size of a 32-bit ELF header (64 bytes for 64-bit).
	MinELFHeaderSize int64 = 52

	// ELF32HeaderSize and ELF64HeaderSize are the exact sizes of standard ELF headers.
	ELF32HeaderSize uint16 = 52
	ELF64HeaderSize uint16 = 64

	// MaxProgramHeaders caps the number of Program Header Table entries (PT_*)
	// HexHound will inspect.
	MaxProgramHeaders uint16 = 256

	// MaxSectionHeaders caps the number of Section Header Table entries (SHT_*)
	// HexHound will inspect.
	MaxSectionHeaders uint16 = 512

	// MaxSectionNameTableBytes caps the size of the .shstrtab section string
	// table read into memory for resolving section names (1 MiB).
	MaxSectionNameTableBytes uint64 = 1024 * 1024

	// MinSectionBytesForEntropy skips tiny sections whose Shannon entropy is
	// statistically noisy.
	MinSectionBytesForEntropy uint64 = 1024

	// MaxEntropyScanPerSection caps bytes hashed per individual ELF section (16 MiB).
	MaxEntropyScanPerSection int64 = 16 * 1024 * 1024

	// MaxTotalEntropyScanBytes caps cumulative section bytes scanned for entropy
	// across an entire ELF file (64 MiB).
	MaxTotalEntropyScanBytes int64 = 64 * 1024 * 1024

	// HighEntropyThreshold flags sections above 7.2 bits/byte (out of 8.0),
	// characteristic of UPX packing, encryption, or compressed payloads.
	HighEntropyThreshold float64 = 7.2

	// MinOverlayBytes ignores trivial alignment padding after the ELF image
	// while flagging substantive trailing payloads (16 bytes).
	MinOverlayBytes int64 = 16

	// MaxSampleItems bounds how many segment/section names are listed inside
	// summarized ELF findings.
	MaxSampleItems int = 5

	// scanBufSize is the fixed scratch buffer size used when streaming section entropy.
	scanBufSize = 32 * 1024
)
