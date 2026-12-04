package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/rampart-aspm/sbom-parsers/pkg/normalize"
)

// Options is reserved for options of the reader. An SBOM is assets: a CPE reference is an identifier of the package, not a
// vulnerability, and nothing here turns one into a finding (docs/34 section 0b).
type Options struct{}

// Event types emitted as JSONL to stdout
const (
	EventMetadata  = "metadata"
	EventComponent = "component"
	EventEdge      = "edge"
)

// MetadataEvent describes top-level SBOM information.
type MetadataEvent struct {
	Type         string `json:"type"`
	Format       string `json:"format"`
	SpecVersion  string `json:"spec_version"`
	SerialNumber string `json:"serial_number,omitempty"`
	Timestamp    string `json:"timestamp,omitempty"`
	ToolName     string `json:"tool_name,omitempty"`
	RootRef      string `json:"root_ref,omitempty"`
}

// ComponentEvent describes an extracted software package/asset.
type ComponentEvent struct {
	Type     string            `json:"type"`
	Ref      string            `json:"ref"`
	Name     string            `json:"name"`
	Group    string            `json:"group,omitempty"`
	Version  string            `json:"version,omitempty"`
	Purl     string            `json:"purl,omitempty"`
	PurlBase string            `json:"purl_base,omitempty"`
	CompType string            `json:"component_type,omitempty"`
	Scope    string            `json:"scope,omitempty"`
	Licenses []string          `json:"licenses,omitempty"`
	Hashes   map[string]string `json:"hashes,omitempty"`
	IsRoot   bool              `json:"is_root,omitempty"`
	identity
}

// identity is who made a package and where it is described, as the document states it. A key the document does not
// fill (or fills with NOASSERTION or NONE) is left out of the line: the host stores nothing rather than a guess. The
// CPE is carried as written and is never used for matching. SPDX has no publisher field, so none is emitted.
type identity struct {
	CPE          string        `json:"cpe,omitempty"`
	Supplier     string        `json:"supplier,omitempty"`
	Authors      []string      `json:"authors,omitempty"`
	Copyright    string        `json:"copyright,omitempty"`
	ExternalRefs []externalRef `json:"external_refs,omitempty"`
}

// externalRef is one external reference of a package (website, distribution, or another reference that is a URL).
type externalRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// spdxRef is one externalRefs entry, whichever form it came from.
type spdxRef struct{ category, refType, locator string }

// spdxPackageFacts are the identity fields of an SPDX 2 package, as written.
type spdxPackageFacts struct {
	supplier, originator, copyright, purpose, homepage, download string
	refs                                                         []spdxRef
}

// stated is the value, or nothing when SPDX says it does not know (NOASSERTION) or that there is none (NONE).
func stated(v string) string {
	v = strings.TrimSpace(v)
	if strings.EqualFold(v, "NOASSERTION") || strings.EqualFold(v, "NONE") {
		return ""
	}
	return v
}

// agentName is the name in "Organization: Acme" or "Person: Jane (jane@acme.example)", without the prefix.
func agentName(v string) string {
	v = stated(v)
	for _, p := range []string{"Organization:", "Person:"} {
		if len(v) >= len(p) && strings.EqualFold(v[:len(p)], p) {
			return strings.TrimSpace(v[len(p):])
		}
	}
	return v
}

// purposeType is the CycloneDX component type for an SPDX primaryPackagePurpose, only where the two mean the same.
func purposeType(v string) string {
	switch p := strings.ToUpper(strings.TrimSpace(v)); p {
	case "APPLICATION", "FRAMEWORK", "LIBRARY", "CONTAINER", "OPERATING-SYSTEM", "DEVICE", "FIRMWARE", "FILE":
		return strings.ToLower(p)
	}
	return ""
}

func isURL(v string) bool { return strings.Contains(v, "://") }

// identity reads the facts of a package into the event fields, and returns the component type.
func (f spdxPackageFacts) identity() (identity, string) {
	id := identity{Supplier: agentName(f.supplier), Copyright: stated(f.copyright)}
	if a := agentName(f.originator); a != "" {
		id.Authors = []string{a}
	}
	if h := stated(f.homepage); isURL(h) {
		id.ExternalRefs = append(id.ExternalRefs, externalRef{Type: "website", URL: h})
	}
	if d := stated(f.download); isURL(d) {
		id.ExternalRefs = append(id.ExternalRefs, externalRef{Type: "distribution", URL: d})
	}
	for _, r := range f.refs {
		t, loc := strings.TrimSpace(r.refType), strings.TrimSpace(r.locator)
		switch lt := strings.ToLower(t); {
		case lt == "purl" || loc == "":
		case lt == "cpe23type" || lt == "cpe22type":
			if id.CPE == "" && strings.EqualFold(strings.ReplaceAll(strings.TrimSpace(r.category), "_", "-"), "SECURITY") {
				id.CPE = loc
			}
		case strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://"):
			id.ExternalRefs = append(id.ExternalRefs, externalRef{Type: t, URL: loc})
		}
	}
	return id, purposeType(f.purpose)
}

// EdgeEvent describes a dependency graph relationship.
type EdgeEvent struct {
	Type   string `json:"type"`
	From   string `json:"from"`
	To     string `json:"to"`
	Direct bool   `json:"direct"`
}

// ParseSPDXStream streams SPDX (JSON, JSON-LD, or Tag-Value) into line-delimited JSON events.
func ParseSPDXStream(r io.Reader, w io.Writer, opts Options) error {
	out := bufio.NewWriter(w)
	defer out.Flush()

	emit := func(v any) error {
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := out.Write(data); err != nil {
			return err
		}
		return out.WriteByte('\n')
	}

	br := bufio.NewReader(r)
	firstByte, err := peekNonWhitespace(br)
	if err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}

	if firstByte == '{' {
		return parseSPDXJSONStream(br, emit, opts)
	}
	return parseSPDXTagValueStream(br, emit, opts)
}

func peekNonWhitespace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			_ = br.UnreadByte()
			return b, nil
		}
	}
}

// raw structures for streaming SPDX JSON
type rawSPDXCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type rawSPDXPackage struct {
	Name             string `json:"name"`
	SPDXID           string `json:"SPDXID"`
	VersionInfo      string `json:"versionInfo"`
	LicenseConcluded string `json:"licenseConcluded"`
	Checksums        []struct {
		Algorithm     string `json:"algorithm"`
		ChecksumValue string `json:"checksumValue"`
	} `json:"checksums"`
	ExternalRefs []struct {
		ReferenceCategory string `json:"referenceCategory"`
		ReferenceType     string `json:"referenceType"`
		ReferenceLocator  string `json:"referenceLocator"`
	} `json:"externalRefs"`
	Supplier              string `json:"supplier"`
	Originator            string `json:"originator"`
	CopyrightText         string `json:"copyrightText"`
	PrimaryPackagePurpose string `json:"primaryPackagePurpose"`
	Homepage              string `json:"homepage"`
	DownloadLocation      string `json:"downloadLocation"`
}

type rawSPDXRelationship struct {
	SpdxElementId      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSpdxElement string `json:"relatedSpdxElement"`
}

func parseSPDXJSONStream(r io.Reader, emit func(any) error, opts Options) error {
	dec := json.NewDecoder(r)

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("failed to read start token: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("expected '{', got %v", tok)
	}

	var (
		format            = "SPDX"
		specVersion       = "SPDX-2.3"
		docName           = ""
		docNamespace      = ""
		rootRef           = ""
		toolName          = ""
		timestamp         = ""
		emittedMetadata   = false
		sawVersion        = false
		bufferedPackages  []rawSPDXPackage
		bufferedEdges     []rawSPDXRelationship
		describedElements = make(map[string]bool)
	)

	// Stream root keys
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			continue
		}

		switch key {
		case "spdxVersion":
			var s string
			_ = dec.Decode(&s)
			if s != "" {
				specVersion = s
				sawVersion = true
			}
		case "name":
			_ = dec.Decode(&docName)
		case "documentNamespace":
			_ = dec.Decode(&docNamespace)
		case "creationInfo":
			var ci rawSPDXCreationInfo
			if err := dec.Decode(&ci); err == nil {
				timestamp = ci.Created
				for _, c := range ci.Creators {
					if strings.HasPrefix(c, "Tool:") {
						toolName = strings.TrimSpace(strings.TrimPrefix(c, "Tool:"))
						break
					}
				}
			}
		case "packages":
			if err := expectDelim(dec, '['); err != nil {
				return err
			}
			for dec.More() {
				var pkg rawSPDXPackage
				if err := dec.Decode(&pkg); err != nil {
					return fmt.Errorf("failed to decode spdx package: %w", err)
				}
				bufferedPackages = append(bufferedPackages, pkg)
			}
			if err := expectDelim(dec, ']'); err != nil {
				return err
			}
		case "relationships":
			if err := expectDelim(dec, '['); err != nil {
				return err
			}
			for dec.More() {
				var rel rawSPDXRelationship
				if err := dec.Decode(&rel); err != nil {
					return fmt.Errorf("failed to decode spdx relationship: %w", err)
				}
				bufferedEdges = append(bufferedEdges, rel)
				relType := strings.ToUpper(strings.TrimSpace(rel.RelationshipType))
				if relType == "DESCRIBES" && (strings.EqualFold(rel.SpdxElementId, "SPDXRef-DOCUMENT") || rel.SpdxElementId == "") {
					describedElements[rel.RelatedSpdxElement] = true
					if rootRef == "" {
						rootRef = rel.RelatedSpdxElement
					}
				} else if relType == "DESCRIBED_BY" && strings.EqualFold(rel.RelatedSpdxElement, "SPDXRef-DOCUMENT") {
					describedElements[rel.SpdxElementId] = true
					if rootRef == "" {
						rootRef = rel.SpdxElementId
					}
				}
			}
			if err := expectDelim(dec, ']'); err != nil {
				return err
			}
		case "@graph":
			// SPDX 3.0 JSON-LD
			return parseSPDX3Stream(dec, emit, opts)
		default:
			if err := skipValue(dec); err != nil {
				return err
			}
		}
	}

	// An SPDX 2.x document always names its version. Without it the input is not SPDX, and saying "SPDX 2.3" for it
	// would store an empty inventory as if it were the document.
	if !sawVersion {
		return fmt.Errorf("not an SPDX document: no spdxVersion")
	}

	// If rootRef is not established by DESCRIBES, check if the first package matches document name or fallback to first
	if rootRef == "" && len(bufferedPackages) > 0 {
		for _, pkg := range bufferedPackages {
			if docName != "" && strings.EqualFold(pkg.Name, docName) {
				rootRef = pkg.SPDXID
				break
			}
		}
		if rootRef == "" {
			rootRef = bufferedPackages[0].SPDXID
		}
	}

	// 1. Emit MetadataEvent
	_ = emit(MetadataEvent{
		Type:         EventMetadata,
		Format:       format,
		SpecVersion:  specVersion,
		SerialNumber: docNamespace,
		Timestamp:    timestamp,
		ToolName:     toolName,
		RootRef:      rootRef,
	})
	emittedMetadata = true

	// 2. Emit ComponentEvents
	for _, pkg := range bufferedPackages {
		purl := ""
		for _, ref := range pkg.ExternalRefs {
			if strings.ToLower(ref.ReferenceType) == "purl" {
				purl = ref.ReferenceLocator
			}
		}

		purlBase := ""
		if purl != "" {
			_, purlBase, _ = normalize.CanonicalPURL(purl)
		}

		var licenses []string
		if pkg.LicenseConcluded != "" && pkg.LicenseConcluded != "NOASSERTION" && pkg.LicenseConcluded != "NONE" {
			licenses = append(licenses, pkg.LicenseConcluded)
		}

		hashes := make(map[string]string)
		for _, cs := range pkg.Checksums {
			if cs.Algorithm != "" && cs.ChecksumValue != "" {
				hashes[strings.ToUpper(cs.Algorithm)] = cs.ChecksumValue
			}
		}

		isRoot := (pkg.SPDXID == rootRef)

		facts := spdxPackageFacts{supplier: pkg.Supplier, originator: pkg.Originator, copyright: pkg.CopyrightText,
			purpose: pkg.PrimaryPackagePurpose, homepage: pkg.Homepage, download: pkg.DownloadLocation}
		for _, ref := range pkg.ExternalRefs {
			facts.refs = append(facts.refs, spdxRef{ref.ReferenceCategory, ref.ReferenceType, ref.ReferenceLocator})
		}
		id, compType := facts.identity()

		_ = emit(ComponentEvent{
			Type:     EventComponent,
			Ref:      pkg.SPDXID,
			Name:     pkg.Name,
			Version:  pkg.VersionInfo,
			Purl:     purl,
			PurlBase: purlBase,
			CompType: compType,
			Licenses: licenses,
			Hashes:   hashes,
			IsRoot:   isRoot,
			identity: id,
		})

	}

	// 3. Emit EdgeEvents
	for _, rel := range bufferedEdges {
		relType := strings.ToUpper(strings.TrimSpace(rel.RelationshipType))
		from := rel.SpdxElementId
		to := rel.RelatedSpdxElement

		switch edgeDirection(relType) {
		case 1:
			_ = emit(EdgeEvent{Type: EventEdge, From: from, To: to, Direct: from == rootRef})
		case -1:
			_ = emit(EdgeEvent{Type: EventEdge, From: to, To: from, Direct: to == rootRef})
		}
	}

	_ = emittedMetadata
	return nil
}

// edgeDirection says what a relationship type means for the dependency graph: 1 when A depends on B, -1 when A is a
// dependency of B (the same edge, written the other way round), 0 when it says nothing about dependencies. The
// spellings of SPDX 2 (DEPENDS_ON) and of SPDX 3 (dependsOn) are the same relation.
func edgeDirection(relType string) int {
	switch strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(relType), "_", "")) {
	case "DEPENDSON", "HASDEPENDENCY", "CONTAINS", "DYNAMICLINK", "STATICLINK":
		return 1
	case "DEPENDENCYOF", "BUILDDEPENDENCYOF", "DEVDEPENDENCYOF", "OPTIONALDEPENDENCYOF", "PROVIDEDDEPENDENCYOF",
		"TESTDEPENDENCYOF", "RUNTIMEDEPENDENCYOF", "CONTAINEDBY":
		return -1
	}
	return 0
}

func parseSPDXTagValueStream(r io.Reader, emit func(any) error, opts Options) error {
	scanner := bufio.NewScanner(r)

	var (
		format       = "SPDX"
		specVersion  = "SPDX-2.3"
		sawVersion   = false
		docName      = ""
		docNamespace = ""
		rootRef      = ""
		toolName     = ""
		timestamp    = ""
	)

	type tagPkg struct {
		Name             string
		SPDXID           string
		Version          string
		LicenseConcluded string
		Purl             string
		PurlBase         string
		Hashes           map[string]string
		facts            spdxPackageFacts
	}

	var (
		packages []tagPkg
		current  *tagPkg
		edges    []EdgeEvent
	)

	flushCurrent := func() {
		if current != nil && current.Name != "" {
			if current.Purl != "" {
				_, current.PurlBase, _ = normalize.CanonicalPURL(current.Purl)
			}
			packages = append(packages, *current)
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, ":", 2)
		if len(parts) < 2 {
			continue
		}

		tag := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		// A value in <text>...</text> can run over several lines; its lines are not tags.
		if strings.HasPrefix(val, "<text>") {
			for !strings.Contains(val, "</text>") && scanner.Scan() {
				val += "\n" + scanner.Text()
			}
			val = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(val), "<text>"), "</text>"))
		}

		switch tag {
		case "SPDXVersion":
			specVersion = val
			sawVersion = val != ""
		case "DocumentName":
			docName = val
		case "DocumentNamespace":
			docNamespace = val
		case "Creator":
			if strings.HasPrefix(val, "Tool:") {
				toolName = strings.TrimSpace(strings.TrimPrefix(val, "Tool:"))
			}
		case "Created":
			timestamp = val
		case "PackageName":
			flushCurrent()
			current = &tagPkg{
				Name:   val,
				Hashes: make(map[string]string),
			}
		case "SPDXID":
			if current != nil {
				current.SPDXID = val
			}
		case "PackageVersion":
			if current != nil {
				current.Version = val
			}
		case "PackageLicenseConcluded":
			if current != nil {
				current.LicenseConcluded = val
			}
		case "PackageChecksum":
			if current != nil {
				csParts := strings.SplitN(val, ":", 2)
				if len(csParts) == 2 {
					alg := strings.ToUpper(strings.TrimSpace(csParts[0]))
					hashVal := strings.TrimSpace(csParts[1])
					current.Hashes[alg] = hashVal
				}
			}
		case "ExternalRef":
			if current != nil {
				fields := strings.Fields(val)
				if len(fields) >= 3 {
					if strings.EqualFold(fields[1], "purl") {
						current.Purl = fields[2]
					}
					current.facts.refs = append(current.facts.refs, spdxRef{fields[0], fields[1], fields[2]})
				}
			}
		case "PackageSupplier":
			if current != nil {
				current.facts.supplier = val
			}
		case "PackageOriginator":
			if current != nil {
				current.facts.originator = val
			}
		case "PackageCopyrightText":
			if current != nil {
				current.facts.copyright = val
			}
		case "PrimaryPackagePurpose":
			if current != nil {
				current.facts.purpose = val
			}
		case "PackageHomePage":
			if current != nil {
				current.facts.homepage = val
			}
		case "PackageDownloadLocation":
			if current != nil {
				current.facts.download = val
			}
		case "Relationship":
			fields := strings.Fields(val)
			if len(fields) >= 3 {
				from := fields[0]
				relType := strings.ToUpper(fields[1])
				to := fields[2]

				switch relType {
				case "DESCRIBES":
					if strings.EqualFold(from, "SPDXRef-DOCUMENT") || rootRef == "" {
						rootRef = to
					}
				case "DESCRIBED_BY":
					if strings.EqualFold(to, "SPDXRef-DOCUMENT") || rootRef == "" {
						rootRef = from
					}
				default:
					switch edgeDirection(relType) {
					case 1:
						edges = append(edges, EdgeEvent{Type: EventEdge, From: from, To: to})
					case -1:
						edges = append(edges, EdgeEvent{Type: EventEdge, From: to, To: from})
					}
				}
			}
		}
	}
	flushCurrent()

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("tag-value scan error: %w", err)
	}

	if !sawVersion {
		return fmt.Errorf("not an SPDX document: no SPDXVersion tag")
	}

	if rootRef == "" && len(packages) > 0 {
		for _, pkg := range packages {
			if docName != "" && strings.EqualFold(pkg.Name, docName) {
				rootRef = pkg.SPDXID
				break
			}
		}
		if rootRef == "" {
			rootRef = packages[0].SPDXID
		}
	}

	// 1. Emit MetadataEvent
	_ = emit(MetadataEvent{
		Type:         EventMetadata,
		Format:       format,
		SpecVersion:  specVersion,
		SerialNumber: docNamespace,
		Timestamp:    timestamp,
		ToolName:     toolName,
		RootRef:      rootRef,
	})

	// 2. Emit ComponentEvents
	for _, pkg := range packages {
		var licenses []string
		if pkg.LicenseConcluded != "" && pkg.LicenseConcluded != "NOASSERTION" && pkg.LicenseConcluded != "NONE" {
			licenses = append(licenses, pkg.LicenseConcluded)
		}

		id, compType := pkg.facts.identity()
		_ = emit(ComponentEvent{
			Type:     EventComponent,
			Ref:      pkg.SPDXID,
			Name:     pkg.Name,
			Version:  pkg.Version,
			Purl:     pkg.Purl,
			PurlBase: pkg.PurlBase,
			CompType: compType,
			Licenses: licenses,
			Hashes:   pkg.Hashes,
			IsRoot:   pkg.SPDXID == rootRef,
			identity: id,
		})

	}

	// 3. Emit EdgeEvents
	for _, e := range edges {
		e.Direct = (e.From == rootRef)
		_ = emit(e)
	}

	return nil
}

func parseSPDX3Stream(dec *json.Decoder, emit func(any) error, opts Options) error {
	var elements []map[string]any
	if err := dec.Decode(&elements); err != nil {
		return fmt.Errorf("spdx 3.0 decode @graph error: %w", err)
	}

	specVer := "SPDX-3.0"
	var rootRef string

	type parsedPkg struct {
		id       string
		name     string
		version  string
		purl     string
		purlBase string
	}
	var pkgs []parsedPkg
	var edges []EdgeEvent

	for _, elem := range elements {
		elemType, _ := elem["@type"].(string)
		spdxID, _ := elem["spdxId"].(string)
		if spdxID == "" {
			spdxID, _ = elem["@id"].(string)
		}

		switch elemType {
		case "SoftwarePackage", "Package":
			name, _ := elem["name"].(string)
			version, _ := elem["packageVersion"].(string)
			purl, _ := elem["packageUrl"].(string)
			purlBase := ""
			if purl != "" {
				_, purlBase, _ = normalize.CanonicalPURL(purl)
			}
			pkgs = append(pkgs, parsedPkg{
				id:       spdxID,
				name:     name,
				version:  version,
				purl:     purl,
				purlBase: purlBase,
			})
		case "Relationship":
			from, _ := elem["from"].(string)
			relType, _ := elem["relationshipType"].(string)
			var targets []string
			if toStr, ok := elem["to"].(string); ok {
				targets = append(targets, toStr)
			} else if toSlice, ok := elem["to"].([]any); ok {
				for _, item := range toSlice {
					if str, ok := item.(string); ok {
						targets = append(targets, str)
					}
				}
			}
			normRel := strings.ToLower(relType)
			for _, target := range targets {
				switch d := edgeDirection(relType); {
				case d == 1:
					edges = append(edges, EdgeEvent{Type: EventEdge, From: from, To: target})
				case d == -1:
					edges = append(edges, EdgeEvent{Type: EventEdge, From: target, To: from})
				case normRel == "describes":
					rootRef = target
				}
			}
		}
	}

	if rootRef == "" && len(pkgs) > 0 {
		rootRef = pkgs[0].id
	}

	_ = emit(MetadataEvent{
		Type:        EventMetadata,
		Format:      "SPDX",
		SpecVersion: specVer,
		RootRef:     rootRef,
	})

	for _, p := range pkgs {
		_ = emit(ComponentEvent{
			Type:     EventComponent,
			Ref:      p.id,
			Name:     p.name,
			Version:  p.version,
			Purl:     p.purl,
			PurlBase: p.purlBase,
			IsRoot:   p.id == rootRef,
		})
	}

	for _, e := range edges {
		e.Direct = (e.From == rootRef)
		_ = emit(e)
	}

	return nil
}

func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != d {
		return fmt.Errorf("expected delimiter '%s', got %v", string(d), tok)
	}
	return nil
}

func skipValue(dec *json.Decoder) error {
	var v any
	return dec.Decode(&v)
}
