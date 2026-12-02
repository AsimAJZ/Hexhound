package zip

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeSubtypeMismatch     = "zip.subtype_structure_mismatch"
	CodeOOXMLMacroPresent   = "zip.ooxml_macro_present"
	CodeOOXMLEmbeddedObject = "zip.ooxml_embedded_object"
)

// Result is the complete output of the ZIP format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path and runs the full static ZIP analyzer (EOCD, Central Directory,
// Local File Header parity, and OOXML/JAR subtype checks) without extracting files.
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening ZIP file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat ZIP file: %v", err),
		}
	}

	return Analyze(file, info.Size(), filepath.Base(path))
}

// Analyze inspects a ZIP archive from ra using fileName's extension for subtype checks.
func Analyze(ra io.ReaderAt, fileSize int64, fileName string) Result {
	eocdRes := FindEOCD(ra, fileSize)
	res := Result{
		Findings:     eocdRes.Findings,
		Status:       eocdRes.Status,
		StatusReason: eocdRes.StatusReason,
	}
	if !eocdRes.CanWalkCD {
		return res
	}

	cdRes := WalkCentralDirectory(ra, eocdRes.EOCD)
	res.Findings = append(res.Findings, cdRes.Findings...)
	if cdRes.Status == scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = cdRes.StatusReason
	}
	if !cdRes.CanInspectLFH {
		return res
	}

	cdFlaggedOverlap := hasZIPFindingCode(cdRes.Findings, CodeOverlappingEntries)
	lfhRes := InspectLocalHeaders(ra, eocdRes.EOCD, cdRes.Entries, cdFlaggedOverlap)
	res.Findings = append(res.Findings, lfhRes.Findings...)
	if lfhRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = lfhRes.StatusReason
	}

	// Subtype checks only inspect Central Directory entry names, so they remain safe
	// to run even if individual Local File Headers had parity mismatches.
	res.Findings = append(res.Findings, InspectSubtype(fileName, cdRes.Entries)...)
	return res
}

// InspectSubtype validates expected container layouts for DOCX/XLSX/PPTX/JAR extensions
// and flags high-risk OOXML members (VBA macros and embedded objects).
func InspectSubtype(fileName string, entries []CDEntry) []scan.Finding {
	ext := strings.ToLower(filepath.Ext(fileName))

	entrySet := make(map[string]struct{}, len(entries))
	var (
		hasClassFile bool
		macroEntry   string
		embedCount   int
		firstEmbed   string
	)

	for _, e := range entries {
		norm := normalizeEntryPath(e.Name)
		entrySet[norm] = struct{}{}

		rawSlashes := strings.ReplaceAll(e.Name, "\\", "/")
		isDirEntry := strings.HasSuffix(rawSlashes, "/")

		if !isDirEntry && strings.HasSuffix(norm, ".class") {
			hasClassFile = true
		}

		if !isDirEntry && isMacroEntry(norm) && macroEntry == "" {
			macroEntry = e.Name
		}

		if !isDirEntry && isOOXMLEmbeddingEntry(norm) {
			if embedCount == 0 {
				firstEmbed = e.Name
			}
			embedCount++
		}
	}

	_, hasContentTypes := entrySet["[content_types].xml"]
	_, hasManifest := entrySet["meta-inf/manifest.mf"]

	var findings []scan.Finding

	// 1. Validate claimed subtype layout against Central Directory members.
	switch ext {
	case ".docx", ".docm":
		_, hasDoc := entrySet["word/document.xml"]
		if !hasContentTypes || !hasDoc {
			findings = append(findings, policyFinding(
				CodeSubtypeMismatch,
				fmt.Sprintf("File has %s extension, but archive lacks required Word Open XML members ([Content_Types].xml and word/document.xml).", ext),
			))
		}

	case ".xlsx", ".xlsm":
		_, hasWorkbook := entrySet["xl/workbook.xml"]
		if !hasContentTypes || !hasWorkbook {
			findings = append(findings, policyFinding(
				CodeSubtypeMismatch,
				fmt.Sprintf("File has %s extension, but archive lacks required Excel Open XML members ([Content_Types].xml and xl/workbook.xml).", ext),
			))
		}

	case ".pptx", ".pptm":
		_, hasPres := entrySet["ppt/presentation.xml"]
		if !hasContentTypes || !hasPres {
			findings = append(findings, policyFinding(
				CodeSubtypeMismatch,
				fmt.Sprintf("File has %s extension, but archive lacks required PowerPoint Open XML members ([Content_Types].xml and ppt/presentation.xml).", ext),
			))
		}

	case ".jar":
		if !hasManifest && !hasClassFile {
			findings = append(findings, policyFinding(
				CodeSubtypeMismatch,
				"File has .jar extension, but archive contains neither META-INF/MANIFEST.MF nor any compiled .class files.",
			))
		}
	}

	// 2. Inspect Office macro and embedding indicators whenever the file claims an
	// OOXML extension or contains an OOXML [Content_Types].xml manifest.
	if isOOXMLExt(ext) || hasContentTypes {
		if macroEntry != "" {
			if isMacroFreeOOXMLExt(ext) {
				findings = append(findings, policyFinding(
					CodeOOXMLMacroPresent,
					fmt.Sprintf("Detected VBA macro binary %q inside a macro-free %s container (macros are only expected in .docm/.xlsm/.pptm files).", macroEntry, ext),
				))
			} else {
				findings = append(findings, policyFinding(
					CodeOOXMLMacroPresent,
					fmt.Sprintf("Detected Office VBA macro binary %q inside OOXML container.", macroEntry),
				))
			}
		}

		if embedCount > 0 {
			findings = append(findings, policyFinding(
				CodeOOXMLEmbeddedObject,
				fmt.Sprintf("OOXML container includes %d embedded object(s) (e.g., %q); Office embeddings can carry nested OLE packages or executables.", embedCount, firstEmbed),
			))
		}
	}

	return findings
}

func isOOXMLExt(ext string) bool {
	switch ext {
	case ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm":
		return true
	default:
		return false
	}
}

func isMacroFreeOOXMLExt(ext string) bool {
	switch ext {
	case ".docx", ".xlsx", ".pptx":
		return true
	default:
		return false
	}
}

func isMacroEntry(norm string) bool {
	return norm == "vbaproject.bin" || strings.HasSuffix(norm, "/vbaproject.bin")
}

func isOOXMLEmbeddingEntry(norm string) bool {
	return strings.HasPrefix(norm, "word/embeddings/") ||
		strings.HasPrefix(norm, "xl/embeddings/") ||
		strings.HasPrefix(norm, "ppt/embeddings/")
}

func hasZIPFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
