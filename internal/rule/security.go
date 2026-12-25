// Package rule defines gruff-go's rule registry and analysers.
//
// This file holds two parser-only security rules, security.tls-insecure-config and security.archive-path-traversal.
// Both read only the syntax tree, with no type information, so they flag what the file spells out and miss values that come from elsewhere.
package rule

import (
	"bytes"
	"go/ast"
	"go/printer"
	"go/token"

	"github.com/blundergoat/gruff-go/internal/finding"
	"github.com/blundergoat/gruff-go/internal/parser"
)

// TLSInsecureConfigRule flags tls.Config literals with concrete insecure settings.
//
// It backs the security.tls-insecure-config rule ID, on by default at warning severity.
// Only values written inside the literal count, so cfg.InsecureSkipVerify = true or a field set from a variable is not flagged.
type TLSInsecureConfigRule struct{}

// Definition declares the security.tls-insecure-config rule for direct TLS misconfiguration evidence.
// It returns the same populated Definition on every call: security pillar, warning severity, high confidence, enabled by default.
func (TLSInsecureConfigRule) Definition() Definition {
	return Definition{
		ID:                  "security.tls-insecure-config",
		Title:               "TLS insecure config",
		Description:         "Flags tls.Config literals that disable certificate verification or allow obsolete TLS protocol versions.",
		Pillar:              finding.PillarSecurity,
		Severity:            finding.SeverityWarning,
		Confidence:          finding.ConfidenceMedium,
		FalsePositiveShapes: []FalsePositiveShape{{Shape: "The rule reports `InsecureSkipVerify: true` in a `tls.Config` literal even when the same literal supplies a `VerifyConnection` callback for ACME TLS-ALPN verification.", Mitigation: "Document beside the flag that `VerifyConnection` handles hostname verification, and confirm that the callback checks the self-signed certificate's signature, negotiated protocol, certificate count, and critical extensions."}},
		DefaultEnabled:      true,
		Tags:                []string{"security", "tls"},
		Remediation:         "Keep certificate verification enabled and require TLS 1.2 or newer for minimum protocol versions.",
	}
}

// AnalyzeUnit emits findings for tls.Config literals with explicit insecure field values.
//
// unit is the parsed file; Config literals are matched only through its crypto/tls import names, anywhere in the file.
// It returns one finding per InsecureSkipVerify set to the literal true or MinVersion set to VersionSSL30, VersionTLS10 or VersionTLS11.
// The result is nil when unit has no AST or FileSet, and empty but non-nil when no insecure field is found.
func (TLSInsecureConfigRule) AnalyzeUnit(unit parser.Unit, _ Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil {
		return nil
	}
	tlsPackages := packageImportNames(unit.AST, "crypto/tls", "tls")
	findings := []finding.Finding{}
	ast.Inspect(unit.AST, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || !isTLSConfigLiteral(literal, tlsPackages) {
			return true
		}
		for _, element := range literal.Elts {
			keyValue, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			field, ok := keyValue.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch field.Name {
			case "InsecureSkipVerify":
				// Go documents InsecureSkipVerify with VerifyConnection as the way to replace the default check, not to drop it.
				if isTrueLiteral(keyValue.Value) && !suppliesVerifyConnection(literal) {
					findings = append(findings, tlsConfigFinding(unit, keyValue, "TLS config disables certificate verification", field.Name, "true"))
				}
			// A numeric MinVersion such as 0x0301 or one held in a variable is not flagged; only the named SSL 3.0, TLS 1.0 and TLS 1.1 constants are.
			case "MinVersion":
				value, unsafe := unsafeTLSMinVersion(keyValue.Value, tlsPackages)
				if unsafe {
					findings = append(findings, tlsConfigFinding(unit, keyValue, "TLS config permits obsolete minimum version", field.Name, value))
				}
			}
		}
		return true
	})
	return findings
}

// isTLSConfigLiteral reports whether literal has type crypto/tls.Config through a selector import name.
// tlsPackages holds the file's local names for crypto/tls; a Config literal written without a package selector reports false.
func isTLSConfigLiteral(literal *ast.CompositeLit, tlsPackages map[string]bool) bool {
	selector, ok := literal.Type.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Config" {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && tlsPackages[receiver.Name]
}

// isTrueLiteral reports whether expr is the boolean literal true.
func isTrueLiteral(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == "true"
}

// unsafeTLSMinVersion reports obsolete crypto/tls version selectors that should not be a minimum version.
//
// expr is the MinVersion value and tlsPackages the file's local names for crypto/tls; only VersionSSL30, VersionTLS10 and VersionTLS11 count.
// It returns the selector text with its import name, such as tls.VersionTLS10, and true; any other expr gives an empty string and false.
func unsafeTLSMinVersion(expr ast.Expr, tlsPackages map[string]bool) (string, bool) {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok || !tlsPackages[receiver.Name] {
		return "", false
	}
	switch selector.Sel.Name {
	case "VersionSSL30", "VersionTLS10", "VersionTLS11":
		return receiver.Name + "." + selector.Sel.Name, true
	default:
		return "", false
	}
}

// suppliesVerifyConnection reports whether literal sets VerifyConnection to a callback that can refuse a connection.
// A function literal that only ever returns nil accepts every certificate, so it counts for no more than nil does.
func suppliesVerifyConnection(literal *ast.CompositeLit) bool {
	for _, element := range literal.Elts {
		keyValue, ok := element.(*ast.KeyValueExpr)
		if !ok || !exprIsIdent(keyValue.Key, "VerifyConnection") {
			continue
		}
		callback := ast.Unparen(keyValue.Value)
		function, isLiteral := callback.(*ast.FuncLit)
		return !exprIsIdent(callback, "nil") && (!isLiteral || canReturnError(function))
	}
	return false
}

// canReturnError reports whether function returns anything but a plain nil. A bare return counts, since the body may have set a named result.
func canReturnError(function *ast.FuncLit) bool {
	found := false
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			found = found || len(current.Results) != 1 || !exprIsIdent(ast.Unparen(current.Results[0]), "nil")
		}
		return !found
	})
	return found
}

// tlsConfigFinding builds a finding located at the unsafe tls.Config field key, so the report points at that key's line and column.
//
// unit supplies the file path and the FileSet that turns the keyValue key into a line and column; message becomes the finding message.
// It returns a Finding with only Message, File, Location and Metadata set; field and value are stored as metadata under their own names.
func tlsConfigFinding(unit parser.Unit, keyValue *ast.KeyValueExpr, message string, field string, value string) finding.Finding {
	position := unit.FileSet.Position(keyValue.Key.Pos())
	return finding.Finding{
		Message:  message,
		File:     unit.File.Path,
		Location: &finding.Location{Line: position.Line, Column: position.Column},
		Metadata: map[string]any{
			"field": field,
			"value": value,
		},
	}
}

// ArchivePathTraversalRule flags archive extraction paths that use entry names without containment evidence.
//
// It backs the security.archive-path-traversal rule ID, on by default at advisory severity.
// A zip or tar entry named ../../etc/passwd, joined straight onto an extraction directory, can land outside it; this rule looks for that join.
type ArchivePathTraversalRule struct{}

// Definition declares the security.archive-path-traversal rule for parser-only archive extraction evidence.
// It returns the same populated Definition on every call: security pillar, advisory severity, medium confidence, enabled by default.
func (ArchivePathTraversalRule) Definition() Definition {
	return Definition{
		ID:             "security.archive-path-traversal",
		Title:          "Archive path traversal",
		Description:    "Flags extraction paths joined from a tar header or zip entry name without a containment check that rejects absolute and parent-escaping entries, made beside the join or inside a same-package helper.",
		Pillar:         finding.PillarSecurity,
		Severity:       finding.SeverityAdvisory,
		Confidence:     finding.ConfidenceMedium,
		DefaultEnabled: true,
		Tags:           []string{"archive", "security"},
		Remediation:    "Clean the joined path and verify it stays within the extraction root before creating files.",
	}
}

// AnalyzeUnit emits findings for archive entry names joined into extraction paths without containment checks.
//
// unit is the parsed file; with an archive/zip or archive/tar import name, every function body is scanned, function literals included.
// ctx supplies the sibling files whose same-package helpers may prove containment.
// It returns one finding per path or path/filepath Join call that takes an entry name and has no containment evidence.
//
// An entry name is the Name of a tar header read from a tar reader's Next, of a zip entry ranged or indexed from a File list,
// or of a value declared as *tar.Header, *zip.File or zip.FileHeader; any other Name field, such as a configured stream name, is ignored.
//
// The result is nil without an AST or FileSet, or when packageImportNames finds no archive/zip or archive/tar import name in unit.
// Otherwise it is empty but non-nil when no join is flagged.
func (ArchivePathTraversalRule) AnalyzeUnit(unit parser.Unit, ctx Context) []finding.Finding {
	if unit.AST == nil || unit.FileSet == nil || !importsArchivePackage(unit.AST) {
		return nil
	}
	scan := newArchiveScan(unit, ctx)
	findings := []finding.Finding{}
	for _, decl := range unit.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		entries := scan.archiveEntries(fn)
		findings = scan.checkBody(fn.Body, nil, map[string]ast.Expr{}, entries, findings)
	}
	return findings
}

// checkBody appends a finding for each unguarded archive join in body and recurses into body's function literals.
//
// enclosing lists the bodies around body, innermost first; a literal sees their guards and their entry-name locals.
// outerVars are the entry-name locals of the enclosing bodies, and entries the identifiers that hold one archive entry.
// It returns findings with this body's findings appended.
func (s *archiveScan) checkBody(body *ast.BlockStmt, enclosing []*ast.BlockStmt, outerVars map[string]ast.Expr, entries map[string]bool, findings []finding.Finding) []finding.Finding {
	vars := collectArchiveNameVars(body, entries)
	for name, expr := range outerVars {
		if _, own := vars[name]; !own {
			vars[name] = expr
		}
	}
	scopes := append([]*ast.BlockStmt{body}, enclosing...)
	ast.Inspect(body, func(node ast.Node) bool {
		// Extraction inside a func literal, such as a goroutine or a per-entry callback, is checked with its own guards and those of the bodies around it.
		if lit, nested := node.(*ast.FuncLit); nested {
			findings = s.checkBody(lit.Body, scopes, vars, entries, findings)
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok || !isPathJoinCall(call, s.pathPackages) {
			return true
		}
		entryExpr, ok := archiveEntryNameArg(call.Args, vars, entries)
		if !ok {
			return true
		}
		// A real check, such as filepath.IsLocal(f.Name) or a Rel result tested for "..", in this body or an enclosing one keeps the join quiet.
		if s.joinIsContained(scopes, call, entryExpr, vars) {
			return true
		}
		position := s.unit.FileSet.Position(call.Pos())
		findings = append(findings, finding.Finding{
			Message:  "archive entry path is joined without containment check",
			File:     s.unit.File.Path,
			Location: &finding.Location{Line: position.Line, Column: position.Column},
			Metadata: map[string]any{
				"entry":        formatExpr(entryExpr),
				"missingCheck": "containment",
			},
		})
		return true
	})
	return findings
}

// importsArchivePackage reports whether file imports archive/zip or archive/tar, excluding blank and dot imports.
// A file that reaches either package only through a dot import is never checked by security.archive-path-traversal.
func importsArchivePackage(file *ast.File) bool {
	return len(packageImportNames(file, "archive/zip", "zip")) > 0 || len(packageImportNames(file, "archive/tar", "tar")) > 0
}

// archiveEntries records the identifiers in fn that hold one tar header or zip entry, parameters and function literals included.
//
// A tar header is the first result of Next on a tar reader. A tar reader comes from tar.NewReader, a *tar.Reader declaration,
// or a function in this file whose first result is *tar.Reader; a struct field the file declares as *tar.Reader is one too, as in e.tr.Next().
//
// A zip entry is the value ranged from any File list, or one indexed from it, in a file that imports archive/zip.
// A value declared as *tar.Header, *zip.File or zip.FileHeader counts too; names are matched by spelling, without scopes.
// It returns an empty map, not nil, when fn holds no archive entry.
func (s *archiveScan) archiveEntries(fn *ast.FuncDecl) map[string]bool {
	readers := map[string]bool{}
	entries := map[string]bool{}
	ast.Inspect(fn, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.Field:
			s.recordArchiveDecl(typed.Names, typed.Type, readers, entries)
		case *ast.ValueSpec:
			s.recordArchiveDecl(typed.Names, typed.Type, readers, entries)
			if len(typed.Names) > 0 && len(typed.Values) == 1 && s.isTarReaderConstructor(typed.Values[0]) {
				readers[typed.Names[0].Name] = true
			}
		case *ast.AssignStmt:
			if len(typed.Lhs) > 0 && len(typed.Rhs) == 1 && s.isTarReaderConstructor(typed.Rhs[0]) {
				recordIdent(typed.Lhs[0], readers)
			}
		}
		return true
	})
	ast.Inspect(fn, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.ValueSpec:
			if len(typed.Names) > 0 && len(typed.Values) == 1 && s.isEntrySource(typed.Values[0], readers) {
				entries[typed.Names[0].Name] = true
			}
		case *ast.AssignStmt:
			if len(typed.Lhs) > 0 && len(typed.Rhs) == 1 && s.isEntrySource(typed.Rhs[0], readers) {
				recordIdent(typed.Lhs[0], entries)
			}
		case *ast.RangeStmt:
			if typed.Value != nil && s.isZipFileList(typed.X) {
				recordIdent(typed.Value, entries)
			}
		}
		return true
	})
	return entries
}

// recordArchiveDecl adds names to readers when typeExpr is a tar reader type, or to entries when it is a tar header or zip entry type.
// Other types, and the blank identifier, add nothing. It returns no value.
func (s *archiveScan) recordArchiveDecl(names []*ast.Ident, typeExpr ast.Expr, readers, entries map[string]bool) {
	target := map[string]bool(nil)
	switch {
	case s.isArchiveType(typeExpr, s.tarNames, "Reader"):
		target = readers
	case s.isArchiveType(typeExpr, s.tarNames, "Header"), s.isArchiveType(typeExpr, s.zipNames, "File"), s.isArchiveType(typeExpr, s.zipNames, "FileHeader"):
		target = entries
	default:
		return
	}
	for _, name := range names {
		recordIdent(name, target)
	}
}

// isArchiveType reports whether typeExpr is pkg.typeName or *pkg.typeName for one of the import names in pkgNames.
func (s *archiveScan) isArchiveType(typeExpr ast.Expr, pkgNames map[string]bool, typeName string) bool {
	if star, ok := typeExpr.(*ast.StarExpr); ok {
		typeExpr = star.X
	}
	selector, ok := typeExpr.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != typeName {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && pkgNames[pkg.Name]
}

// isTarReaderConstructor reports whether expr is a tar.NewReader call through one of the file's archive/tar import names,
// or a call to a function in this file whose first result is *tar.Reader.
func (s *archiveScan) isTarReaderConstructor(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	if fn, local := call.Fun.(*ast.Ident); local {
		return s.tarReaderFuncs[fn.Name]
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "NewReader" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && s.tarNames[pkg.Name]
}

// isEntrySource reports whether expr yields one archive entry: Next on a recorded tar reader or a *tar.Reader struct field,
// or one element indexed from a zip File list.
func (s *archiveScan) isEntrySource(expr ast.Expr, readers map[string]bool) bool {
	switch typed := expr.(type) {
	case *ast.CallExpr:
		selector, ok := typed.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Next" {
			return false
		}
		switch reader := selector.X.(type) {
		case *ast.Ident:
			return readers[reader.Name]
		case *ast.SelectorExpr:
			return s.tarReaderFields[reader.Sel.Name]
		}
		return false
	case *ast.IndexExpr:
		return s.isZipFileList(typed.X)
	}
	return false
}

// isZipFileList reports whether expr selects a File list, as in reader.File, in a file that imports archive/zip.
func (s *archiveScan) isZipFileList(expr ast.Expr) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "File" && len(s.zipNames) > 0
}

// recordIdent adds expr's name to names when expr is a non-blank identifier, and returns no value.
func recordIdent(expr ast.Expr, names map[string]bool) {
	if ident, ok := expr.(*ast.Ident); ok && ident.Name != "_" {
		names[ident.Name] = true
	}
}

// collectArchiveNameVars records locals assigned from archive entry Name fields, so name := header.Name then a Join on name is still caught.
//
// body is a function body; var declarations and assignments are scanned, skipping nested function literals and the blank identifier.
// entries holds the identifiers that carry one archive entry; a Name field on anything else is not an entry name.
// It returns a map from each such local name to the Name selector assigned to it; the map is empty, not nil, when no local qualifies.
//
// A later non-Name assignment does not clear a recorded local, so name = filepath.Base(name) still counts as an entry name.
func collectArchiveNameVars(body *ast.BlockStmt, entries map[string]bool) map[string]ast.Expr {
	vars := map[string]ast.Expr{}
	ast.Inspect(body, func(node ast.Node) bool {
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		switch stmt := node.(type) {
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if name.Name == "_" || i >= len(stmt.Values) || !isArchiveEntryName(stmt.Values[i], entries) {
					continue
				}
				vars[name.Name] = stmt.Values[i]
			}
		case *ast.AssignStmt:
			for i, lhs := range stmt.Lhs {
				name, ok := lhs.(*ast.Ident)
				if !ok || name.Name == "_" || i >= len(stmt.Rhs) || !isArchiveEntryName(stmt.Rhs[i], entries) {
					continue
				}
				vars[name.Name] = stmt.Rhs[i]
			}
		}
		return true
	})
	return vars
}

// isPathJoinCall reports whether call is path/filepath.Join or path.Join through an imported package name.
// pathPackages holds the file's local names for path and path/filepath; a Join call without such a package selector reports false.
func isPathJoinCall(call *ast.CallExpr, pathPackages map[string]bool) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Join" {
		return false
	}
	receiver, ok := selector.X.(*ast.Ident)
	return ok && pathPackages[receiver.Name]
}

// archiveEntryNameArg returns the first archive entry name expression among call arguments, looking through non-containment wrappers.
//
// args are Join call arguments; entry Name selectors, locals in archiveNameVars, and wrappers like Clean, Trim*, or + resolve to the entry name.
// Returns the underlying archive entry name expression and true when one matches, or nil and false otherwise.
func archiveEntryNameArg(args []ast.Expr, archiveNameVars map[string]ast.Expr, entries map[string]bool) (ast.Expr, bool) {
	for _, arg := range args {
		// The first argument built from an archive entry name, even through a wrapper such as filepath.Clean(f.Name), is the one to check.
		if entryExpr, ok := archiveEntryNameInExpr(arg, archiveNameVars, entries); ok {
			return entryExpr, true
		}
	}
	return nil, false
}

// archiveEntryNameInExpr unwraps non-containment transformations around an archive entry Name selector or local alias in expr.
// archiveNameVars maps entry-name locals to their Name selectors, and entries holds the identifiers that carry one archive entry.
// It returns the underlying archive entry expression and true when found, or nil and false otherwise.
func archiveEntryNameInExpr(expr ast.Expr, archiveNameVars map[string]ast.Expr, entries map[string]bool) (ast.Expr, bool) {
	if expr == nil {
		return nil, false
	}
	// A direct entry name, such as hdr.Name or f.Name, is the untrusted input.
	if isArchiveEntryName(expr, entries) {
		return expr, true
	}
	switch node := expr.(type) {
	case *ast.ParenExpr:
		return archiveEntryNameInExpr(node.X, archiveNameVars, entries)
	case *ast.Ident:
		if original, ok := archiveNameVars[node.Name]; ok {
			return original, true
		}
	case *ast.BinaryExpr:
		// Only string joining, as in prefix + f.Name, carries the entry name forward.
		if node.Op != token.ADD {
			return nil, false
		}
		if entryExpr, ok := archiveEntryNameInExpr(node.X, archiveNameVars, entries); ok {
			return entryExpr, true
		}
		return archiveEntryNameInExpr(node.Y, archiveNameVars, entries)
	case *ast.CallExpr:
		switch callName(node) {
		// These calls reshape the name but keep any ../ it carries, so the wrapped name is still untrusted.
		case "Clean", "TrimPrefix", "TrimLeft", "TrimSpace", "ToSlash", "FromSlash":
			if len(node.Args) > 0 {
				return archiveEntryNameInExpr(node.Args[0], archiveNameVars, entries)
			}
		}
	}
	return nil, false
}

// isArchiveEntryName reports whether expr reads the Name field of an archive entry recorded in entries.
// The entry may be reached through its FileHeader, as in f.FileHeader.Name, or indexed from a zip File list, as in r.File[i].Name.
func isArchiveEntryName(expr ast.Expr, entries map[string]bool) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "Name" && isArchiveEntryValue(selector.X, entries)
}

// isArchiveEntryValue reports whether expr is a recorded archive entry, its FileHeader, or an element indexed from a File list.
func isArchiveEntryValue(expr ast.Expr, entries map[string]bool) bool {
	switch node := expr.(type) {
	case *ast.Ident:
		return entries[node.Name]
	case *ast.ParenExpr:
		return isArchiveEntryValue(node.X, entries)
	case *ast.StarExpr:
		return isArchiveEntryValue(node.X, entries)
	case *ast.SelectorExpr:
		return node.Sel.Name == "FileHeader" && isArchiveEntryValue(node.X, entries)
	case *ast.IndexExpr:
		list, ok := node.X.(*ast.SelectorExpr)
		return ok && list.Sel.Name == "File"
	}
	return false
}

// callName returns a best-effort selector or function identifier name.
// call is read by its callee: a selector gives the selected name, an identifier its own name, and any other callee an empty string.
func callName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		return fun.Sel.Name
	case *ast.Ident:
		return fun.Name
	default:
		return ""
	}
}

// formatExpr renders an AST expression for metadata without requiring type information.
//
// expr is printed by go/printer with a fresh token.FileSet rather than the file's own.
// It returns the printed source text, or the fixed text archive entry name when printing fails.
func formatExpr(expr ast.Expr) string {
	var out bytes.Buffer
	if err := printer.Fprint(&out, token.NewFileSet(), expr); err != nil {
		return "archive entry name"
	}
	return out.String()
}
