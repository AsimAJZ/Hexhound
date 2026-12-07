package ole2

const (
	// HeaderSize is the fixed length of the CFB header fields at offset 0.
	// CFB v4 pads the header out to a full 4096-byte sector, so sector 0 always
	// starts at byte offset sectorSize (512 for v3, 4096 for v4).
	HeaderSize int64 = 512

	// MaxFATSectors caps the number of FAT sectors HexHound will load into
	// memory. Even with 4096-byte v4 sectors, 4096 * 4096 = 16 MiB max.
	MaxFATSectors uint32 = 4096

	// MaxFATTableBytes is the hard byte cap on the loaded FAT array (16 MiB).
	MaxFATTableBytes int64 = 16 * 1024 * 1024

	// MaxDIFATSectors caps chained DIFAT sectors beyond the 109 inline slots
	// stored directly in the 512-byte CFB header.
	MaxDIFATSectors uint32 = 256

	// MaxDirectoryEntries caps the total number of 128-byte directory entries
	// HexHound will inspect across the Directory stream chain.
	MaxDirectoryEntries int = 8192

	// MaxChainLength caps the maximum number of sectors followed in any single
	// FAT or DIFAT chain to guard against pathological structures.
	MaxChainLength int = 65536

	// MaxSampleNames bounds how many stream/storage names are listed inside
	// summarized OLE2 findings.
	MaxSampleNames int = 5
)
