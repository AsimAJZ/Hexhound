package ole2

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeDIFATLoop          = "ole2.difat_loop"
	CodeDIFATBoundsInvalid = "ole2.difat_bounds_invalid"
	CodeFATBoundsInvalid   = "ole2.fat_bounds_invalid"
	CodeFATChainLoop       = "ole2.fat_chain_loop"
	CodeFATChainInvalid    = "ole2.fat_chain_invalid"
	CodePolicyChainLimit   = "ole2.policy_chain_limit"
)

// FAT holds the flattened 32-bit Sector Allocation Table entries loaded from
// all FAT sectors referenced by the CFB header and DIFAT chain.
type FAT struct {
	Entries []uint32
}

// FATResult is the outcome of resolving DIFAT chains and loading FAT sectors.
// CanWalkDir is true when at least one FAT sector was loaded without fatal I/O errors.
type FATResult struct {
	FAT          FAT
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
	CanWalkDir   bool
}

// ChainResult holds the ordered regular sector IDs resolved by following a FAT chain.
type ChainResult struct {
	Sectors      []uint32
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// LoadFAT resolves the DIFAT sector list (header inline array + chained DIFAT sectors)
// and reads the bounded FAT table from ra.
func LoadFAT(ra io.ReaderAt, fileSize int64, hdr Header) FATResult {
	res := FATResult{
		Status: scan.StatusComplete,
	}

	fatSectors, difatFindings, status, reason := collectFATSectors(ra, fileSize, hdr)
	res.Findings = append(res.Findings, difatFindings...)
	if status == scan.StatusIncomplete {
		res.Status = status
		res.StatusReason = reason
		return res
	}

	if uint32(len(fatSectors)) < hdr.NumFATSectors {
		res.Findings = append(res.Findings, specFinding(
			CodeFATBoundsInvalid,
			fmt.Sprintf("OLE2 header declares %d FAT sector(s), but DIFAT entries only supply %d.", hdr.NumFATSectors, len(fatSectors)),
		))
	}

	if len(fatSectors) == 0 {
		return res
	}

	entriesPerSector := int(hdr.SectorSize / 4)
	entries := make([]uint32, 0, len(fatSectors)*entriesPerSector)
	secBuf := make([]byte, hdr.SectorSize)

	var (
		badFATCount   int
		firstBadFAT   uint32
		validFATCount int
	)

	for _, secID := range fatSectors {
		off, ok := hdr.SectorInBounds(secID, fileSize)
		if !ok {
			if badFATCount == 0 {
				firstBadFAT = secID
			}
			badFATCount++
			// Preserve FAT index alignment for subsequent valid FAT sectors.
			for j := 0; j < entriesPerSector; j++ {
				entries = append(entries, FreeSect)
			}
			continue
		}

		if err := readExactAt(ra, secBuf, off); err != nil {
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("reading OLE2 FAT sector %d at offset %d: %v", secID, off, err)
			return res
		}

		validFATCount++
		for j := 0; j < entriesPerSector; j++ {
			entries = append(entries, binary.LittleEndian.Uint32(secBuf[j*4:(j+1)*4]))
		}
	}

	if badFATCount > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeFATBoundsInvalid,
			fmt.Sprintf("Detected %d out-of-bounds OLE2 FAT sector reference(s) (first invalid sector ID: 0x%08X).", badFATCount, firstBadFAT),
		))
	}

	res.FAT = FAT{Entries: entries}
	res.CanWalkDir = validFATCount > 0
	return res
}

func collectFATSectors(ra io.ReaderAt, fileSize int64, hdr Header) ([]uint32, []scan.Finding, scan.AnalysisStatus, string) {
	var (
		fatSectors []uint32
		findings   []scan.Finding
		badSent    bool
	)

	// 1. Collect inline DIFAT entries from the 512-byte header (up to 109 slots).
	for _, secID := range hdr.HeaderDIFAT {
		if uint32(len(fatSectors)) >= hdr.NumFATSectors {
			break
		}
		if secID == FreeSect || secID == EndOfChain {
			continue
		}
		if secID > MaxRegSect {
			badSent = true
			continue
		}
		fatSectors = append(fatSectors, secID)
	}

	if badSent {
		findings = append(findings, specFinding(
			CodeDIFATBoundsInvalid,
			"OLE2 header DIFAT array contains an invalid special sector sentinel.",
		))
	}

	// 2. Follow chained DIFAT sectors if declared by the header.
	if hdr.NumDIFATSectors == 0 {
		return fatSectors, findings, scan.StatusComplete, ""
	}

	entriesPerDIFAT := int(hdr.SectorSize/4) - 1 // final uint32 is next DIFAT sector ID
	secBuf := make([]byte, hdr.SectorSize)
	visited := make(map[uint32]struct{}, hdr.NumDIFATSectors)
	cur := hdr.FirstDIFATSector

	for step := uint32(0); cur != EndOfChain && cur != FreeSect; step++ {
		if step >= hdr.NumDIFATSectors {
			findings = append(findings, specFinding(
				CodeDIFATBoundsInvalid,
				fmt.Sprintf("OLE2 DIFAT chain continues past the %d sector(s) declared in the header.", hdr.NumDIFATSectors),
			))
			break
		}

		if _, seen := visited[cur]; seen {
			findings = append(findings, policyFinding(
				CodeDIFATLoop,
				fmt.Sprintf("Detected a circular loop in the OLE2 DIFAT sector chain at sector %d; cyclic sector pointers are a known parser DoS vector.", cur),
			))
			break
		}
		visited[cur] = struct{}{}

		off, ok := hdr.SectorInBounds(cur, fileSize)
		if !ok {
			findings = append(findings, specFinding(
				CodeDIFATBoundsInvalid,
				fmt.Sprintf("OLE2 DIFAT sector pointer 0x%08X falls outside file bounds (%d bytes).", cur, fileSize),
			))
			break
		}

		if err := readExactAt(ra, secBuf, off); err != nil {
			return fatSectors, findings, scan.StatusIncomplete, fmt.Sprintf("reading OLE2 DIFAT sector %d at offset %d: %v", cur, off, err)
		}

		for i := 0; i < entriesPerDIFAT && uint32(len(fatSectors)) < hdr.NumFATSectors; i++ {
			fatID := binary.LittleEndian.Uint32(secBuf[i*4 : (i+1)*4])
			if fatID == FreeSect || fatID == EndOfChain {
				continue
			}
			if fatID > MaxRegSect {
				findings = append(findings, specFinding(
					CodeDIFATBoundsInvalid,
					fmt.Sprintf("OLE2 DIFAT sector %d contains invalid FAT sector sentinel 0x%08X.", cur, fatID),
				))
				continue
			}
			fatSectors = append(fatSectors, fatID)
		}

		cur = binary.LittleEndian.Uint32(secBuf[entriesPerDIFAT*4 : (entriesPerDIFAT+1)*4])
	}

	return fatSectors, findings, scan.StatusComplete, ""
}

// FollowChain walks the FAT starting at startSec until EndOfChain, enforcing
// sector bounds, cycle detection, and MaxChainLength.
func (f FAT) FollowChain(startSec uint32, hdr Header, fileSize int64, maxSectors int, label string) ChainResult {
	res := ChainResult{
		Status: scan.StatusComplete,
	}

	if maxSectors <= 0 || maxSectors > MaxChainLength {
		maxSectors = MaxChainLength
	}

	visited := make(map[uint32]struct{})
	cur := startSec

	for cur != EndOfChain {
		if cur > MaxRegSect {
			res.Findings = append(res.Findings, specFinding(
				CodeFATChainInvalid,
				fmt.Sprintf("OLE2 %s FAT chain encountered unexpected sentinel 0x%08X instead of ENDOFCHAIN.", label, cur),
			))
			break
		}

		if _, seen := visited[cur]; seen {
			res.Findings = append(res.Findings, policyFinding(
				CodeFATChainLoop,
				fmt.Sprintf("Detected a circular loop in the OLE2 %s FAT chain at sector %d; cyclic FAT chains are a known parser DoS vector.", label, cur),
			))
			break
		}

		if len(res.Sectors) >= maxSectors {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicyChainLimit,
				fmt.Sprintf("OLE2 %s FAT chain exceeded HexHound's %d-sector traversal limit.", label, maxSectors),
			))
			res.Status = scan.StatusIncomplete
			res.StatusReason = fmt.Sprintf("OLE2 %s chain exceeded %d-sector policy cap", label, maxSectors)
			break
		}

		if _, ok := hdr.SectorInBounds(cur, fileSize); !ok {
			res.Findings = append(res.Findings, specFinding(
				CodeFATChainInvalid,
				fmt.Sprintf("OLE2 %s FAT chain references out-of-bounds sector %d (file size %d bytes).", label, cur, fileSize),
			))
			break
		}

		visited[cur] = struct{}{}
		res.Sectors = append(res.Sectors, cur)

		if uint64(cur) >= uint64(len(f.Entries)) {
			res.Findings = append(res.Findings, specFinding(
				CodeFATChainInvalid,
				fmt.Sprintf("OLE2 %s FAT chain references sector %d beyond the loaded FAT table (%d entries).", label, cur, len(f.Entries)),
			))
			break
		}

		cur = f.Entries[cur]
	}

	return res
}
