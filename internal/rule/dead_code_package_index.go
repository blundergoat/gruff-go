// Package rule defines gruff-go's rule registry and analysers.
//
// This file builds a parser-only package reference index for private-symbol dead-code checks.
//
// It counts name spellings per directory and package; an eligible private declaration whose name occurs once becomes a dead-code candidate.
// A vendored file, a reflect import or a unit that shouldSkipGeneratedUnit skips marks the whole package skipForPrecision.
package rule

import (
	"github.com/blundergoat/gruff-go/internal/source"
	"go/ast"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// packageReferenceKey identifies one parser-visible package boundary.
//
// Files share a group only with the same directory and package name, so an external _test package there forms its own group.
type packageReferenceKey struct {
	dir         string
	packageName string
}

// packageReferenceIndex stores package groups in both map and deterministic order.
type packageReferenceIndex struct {
	groups  map[packageReferenceKey]*packageReferenceGroup
	ordered []*packageReferenceGroup
}

// packageReferenceGroup carries declarations, references, and skip state for one package.
type packageReferenceGroup struct {
	key              packageReferenceKey
	units            []parser.Unit
	identifierCounts map[string]int
	privateFuncs     []packageSymbolDecl
	privateTypes     []packageSymbolDecl
	privateVars      []packageSymbolDecl
	privateConsts    []packageSymbolDecl
	skipForPrecision bool
}

// packageSymbolDecl records a private top-level declaration with stable source position evidence.
type packageSymbolDecl struct {
	unit parser.Unit
	name string
	pos  token.Pos
}

// newPackageReferenceIndex groups units by package and records parser-only declarations and references.
//
// units are the parsed inputs. A Go unit missing syntax prevents absence-based checks in its directory. ctx controls generated-file handling.
// Its Root locates the package's Go files that the scan left out, such as generated ones, whose references count as well.
//
// A group is marked skipForPrecision when that check skips any of its units, or one of them is a vendor path or imports reflect.
// Returns the index with groups keyed by directory and package name, ordered by those two fields; it has no groups when every unit is ignored.
func newPackageReferenceIndex(units []parser.Unit, ctx Context) packageReferenceIndex {
	index := packageReferenceIndex{groups: map[packageReferenceKey]*packageReferenceGroup{}}
	incompleteDirs := map[string]bool{}
	scanned := map[string]bool{}
	for _, unit := range units {
		scanned[filepath.Clean(unit.File.Path)] = true
		if unit.AST == nil || unit.AST.Name == nil {
			// A budget-skipped Go file may contain references that keep nearby private declarations in use.
			if unit.File.Type == source.FileTypeGo {
				incompleteDirs[filepath.Dir(unit.File.Path)] = true
			}
			continue
		}
		key := packageReferenceKey{dir: filepath.Dir(unit.File.Path), packageName: unit.AST.Name.Name}
		group := index.group(key)
		group.units = append(group.units, unit)
		// A unit shouldSkipGeneratedUnit skips, a vendored file or a reflect import sets skipForPrecision for the whole package, not just that file.
		if shouldSkipGeneratedUnit(unit, ctx) || isVendorPath(unit.File.Path) || importsReflectPackage(unit.AST) {
			group.skipForPrecision = true
		}
		group.countIdentifiers(unit.AST)
		group.collectPrivateDeclarations(unit)
	}
	// Each package scan notes whether all directory references were available for unused-declaration checks.
	for _, group := range index.ordered {
		group.skipForPrecision = group.skipForPrecision || incompleteDirs[group.key.dir]
		// A project without a root on disk, as in a rule test, has no further files to read.
		if ctx.Root != "" && !group.skipForPrecision && group.hasUnreferenced() {
			group.countUnscannedReferences(ctx.Root, scanned)
		}
	}
	index.sortGroups()
	return index
}

// group returns the existing package group or creates one in deterministic map/order state.
// key is the directory and package name pair; a new group is stored in the map and appended to ordered, which sortGroups later sorts.
func (i *packageReferenceIndex) group(key packageReferenceKey) *packageReferenceGroup {
	group, ok := i.groups[key]
	if ok {
		return group
	}
	group = &packageReferenceGroup{key: key, identifierCounts: map[string]int{}}
	i.groups[key] = group
	i.ordered = append(i.ordered, group)
	return group
}

// sortGroups orders groups by directory, then package name, so project-rule findings come out in a stable order before callers emit them.
// Returns no value.
func (i *packageReferenceIndex) sortGroups() {
	sort.Slice(i.ordered, func(left, right int) bool {
		if i.ordered[left].key.dir != i.ordered[right].key.dir {
			return i.ordered[left].key.dir < i.ordered[right].key.dir
		}
		return i.ordered[left].key.packageName < i.ordered[right].key.packageName
	})
}

// countIdentifiers records every identifier spelling in the package syntax tree.
//
// file is one unit's syntax tree; each identifier node in it, declaration names included, adds one to identifierCounts for its spelling.
// Spelling alone counts, so a field, method or local variable sharing a private declaration's name makes that declaration look used.
// Returns no value.
func (g *packageReferenceGroup) countIdentifiers(file *ast.File) {
	ast.Inspect(file, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok {
			g.identifierCounts[ident.Name]++
		}
		return true
	})
}

// collectPrivateDeclarations records top-level private declarations that candidate rules may judge.
// unit is the parsed file whose top-level function and general declarations go to collectPrivateFunc and collectPrivateGenDecl.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateDeclarations(unit parser.Unit) {
	linked := linknameSymbols(unit.AST)
	for _, decl := range unit.AST.Decls {
		switch value := decl.(type) {
		case *ast.FuncDecl:
			// Code outside this package runs a function that a directive hands over, so no call here proves nothing about it.
			if value.Body == nil || !(linked[value.Name.Name] || hasExportDirective(value.Doc)) {
				g.collectPrivateFunc(unit, value)
			}
		case *ast.GenDecl:
			g.collectPrivateGenDecl(unit, value)
		}
	}
}

// linknameSymbols returns the names that a //go:linkname line in file opens to other packages, wherever in the file that line stands.
func linknameSymbols(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if symbols, ok := strings.CutPrefix(comment.Text, "//go:linkname "); ok {
				local, _, _ := strings.Cut(strings.TrimSpace(symbols), " ")
				names[local] = true
			}
		}
	}
	return names
}

// hasExportDirective reports whether doc holds a line that exports the function to C or WebAssembly under a name of its own.
func hasExportDirective(doc *ast.CommentGroup) bool {
	return doc != nil && slices.ContainsFunc(doc.List, func(comment *ast.Comment) bool {
		return strings.HasPrefix(comment.Text, "//export ") ||
			strings.HasPrefix(comment.Text, "//go:export ") ||
			strings.HasPrefix(comment.Text, "//go:wasmexport ")
	})
}

// collectPrivateFunc records parser-visible package-private top-level functions.
//
// unit is the file holding fn and is stored with the record, and fn is skipped when it is a method, has no name, or does not start lowercase.
//
// A name that isReservedFuncName reserves is skipped as well.
// Unlike private types, vars and consts, functions declared in Go test files are recorded too.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateFunc(unit parser.Unit, fn *ast.FuncDecl) {
	if fn.Recv != nil || fn.Name == nil || !startsLowercase(fn.Name.Name) || isReservedFuncName(fn.Name.Name) {
		return
	}
	g.privateFuncs = append(g.privateFuncs, packageSymbolDecl{unit: unit, name: fn.Name.Name, pos: fn.Pos()})
}

// collectPrivateGenDecl records top-level private type, var, and const declarations.
//
// unit is the file holding decl, and decl is routed by its token to collectPrivateTypes, collectPrivateVars or collectPrivateConsts.
// Import declarations match none of those tokens and are ignored.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateGenDecl(unit parser.Unit, decl *ast.GenDecl) {
	switch decl.Tok {
	case token.TYPE:
		g.collectPrivateTypes(unit, decl)
	case token.VAR:
		g.collectPrivateVars(unit, decl)
	case token.CONST:
		g.collectPrivateConsts(unit, decl)
	}
}

// collectPrivateTypes records private named types from production files only.
//
// unit is the file holding decl, and nothing is recorded when its path is a Go test file.
// decl is a type group, and each spec whose name starts lowercase is recorded with its position.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateTypes(unit parser.Unit, decl *ast.GenDecl) {
	if isGoTestFile(unit.File.Path) {
		return
	}
	for _, spec := range decl.Specs {
		typeSpec, ok := spec.(*ast.TypeSpec)
		if !ok || typeSpec.Name == nil || !startsLowercase(typeSpec.Name.Name) {
			continue
		}
		g.privateTypes = append(g.privateTypes, packageSymbolDecl{unit: unit, name: typeSpec.Name.Name, pos: typeSpec.Pos()})
	}
}

// collectPrivateVars records private package vars, excluding common registration and assertion shapes.
//
// unit is the file holding decl, and nothing is recorded when its path is a Go test file.
// decl is a var group whose specs are skipped when isRegistrationValueSpec matches; blank names and names not starting lowercase are skipped too.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateVars(unit parser.Unit, decl *ast.GenDecl) {
	if isGoTestFile(unit.File.Path) {
		return
	}
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok || isRegistrationValueSpec(valueSpec) {
			continue
		}
		for _, name := range valueSpec.Names {
			if name == nil || name.Name == "_" || !startsLowercase(name.Name) {
				continue
			}
			g.privateVars = append(g.privateVars, packageSymbolDecl{unit: unit, name: name.Name, pos: name.Pos()})
		}
	}
}

// collectPrivateConsts records private package consts, excluding iota and multi-name specs.
//
// unit is the file holding decl, and nothing is recorded when its path is a Go test file.
// decl is a const group, skipped whole when any value uses iota; each single-name spec with a non-blank lowercase name is recorded.
// Returns no value.
func (g *packageReferenceGroup) collectPrivateConsts(unit parser.Unit, decl *ast.GenDecl) {
	// A whole iota group is skipped, so an unused member of an enum-style const block never becomes a dead-code candidate.
	if isGoTestFile(unit.File.Path) || genDeclUsesIota(decl) {
		return
	}
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok || len(valueSpec.Names) != 1 {
			continue
		}
		name := valueSpec.Names[0]
		if name == nil || name.Name == "_" || !startsLowercase(name.Name) {
			continue
		}
		g.privateConsts = append(g.privateConsts, packageSymbolDecl{unit: unit, name: name.Name, pos: name.Pos()})
	}
}

// hasUnreferenced reports whether any private declaration of the group still looks unused.
func (g *packageReferenceGroup) hasUnreferenced() bool {
	return slices.ContainsFunc(slices.Concat(g.privateFuncs, g.privateTypes, g.privateVars, g.privateConsts), g.unreferenced)
}

// assemblyReference matches a Go name that assembly code uses, such as skipped in CALL ·skipped(SB).
var assemblyReference = regexp.MustCompile(`·(\w+)`)

// countUnscannedReferences adds the names used in the package's files that the scan left out, so a use in generated or assembly code counts.
//
// root is the project directory on disk, and scanned holds the paths of the parsed inputs, which are not read again. Unreadable files are passed over.
// Returns no value.
func (g *packageReferenceGroup) countUnscannedReferences(root string, scanned map[string]bool) {
	dir := filepath.FromSlash(g.key.dir)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, packageFile := range entries {
		if scanned[filepath.Join(g.key.dir, packageFile.Name())] {
			continue
		}
		var used []string
		switch filepath.Ext(packageFile.Name()) {
		case ".go":
			used = goIdentifiers(readPackageFile(root, filepath.Join(dir, packageFile.Name())))
			// The first identifier in a Go file is its package name.
			if len(used) > 0 && used[0] != g.key.packageName {
				used = nil
			}
		case ".s":
			used = assemblyIdentifiers(readPackageFile(root, filepath.Join(dir, packageFile.Name())))
		}
		for _, name := range used {
			g.identifierCounts[name]++
		}
	}
}

// readPackageFile returns the contents of the regular file at path, or of the one a link there leads to.
//
// The scan does not follow a link it meets, but Go compiles the linked file: etcd links its example tests into the client package that way.
// The result is empty for a link that leaves root, and for anything that is not a readable file.
func readPackageFile(root, path string) []byte {
	target := source.ResolveLinks(path)
	relative, err := filepath.Rel(source.ResolveLinks(root), target)
	if err != nil || !filepath.IsLocal(relative) {
		return nil
	}
	if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	contents, _ := os.ReadFile(target)
	return contents
}

// assemblyIdentifiers returns the Go names that the assembly code in contents uses, in order.
// A TEXT line defines the function it names, so it is not a use.
func assemblyIdentifiers(contents []byte) []string {
	names := []string{}
	for line := range strings.Lines(string(contents)) {
		if strings.HasPrefix(line, "TEXT") {
			continue
		}
		for _, match := range assemblyReference.FindAllStringSubmatch(line, -1) {
			names = append(names, match[1])
		}
	}
	return names
}

// goIdentifiers returns every identifier in the Go source contents, in order.
// It reads tokens instead of parsing, so a syntax error does not hide the uses in the rest of the file.
func goIdentifiers(contents []byte) []string {
	names := []string{}
	var tokens scanner.Scanner
	tokens.Init(token.NewFileSet().AddFile("", -1, len(contents)), contents, nil, 0)
	for {
		_, kind, text := tokens.Scan()
		if kind == token.EOF {
			return names
		}
		if kind == token.IDENT {
			names = append(names, text)
		}
	}
}

// unreferenced reports whether a declaration name appears only at its declaration site.
// decl supplies the name looked up in identifierCounts; the result is true when that spelling occurs at most once across the package files.
func (g *packageReferenceGroup) unreferenced(decl packageSymbolDecl) bool {
	return g.identifierCounts[decl.name] <= 1
}

// isRegistrationValueSpec excludes map/slice registration tables whose use is often declarative.
//
// spec is one var spec; the result is true when any name passes isRegistrationName or a composite literal spells out a map, slice or array type.
//
// It reports false for every other spec, such as one whose values are struct literals, named-type literals, pointers to literals, or calls.
// So collectPrivateVars skips a var whose literal spells out a map, slice or array type, even when nothing uses it.
func isRegistrationValueSpec(spec *ast.ValueSpec) bool {
	for _, name := range spec.Names {
		if name != nil && isRegistrationName(name.Name) {
			return true
		}
	}
	for _, value := range spec.Values {
		if literal, ok := value.(*ast.CompositeLit); ok {
			if _, ok := literal.Type.(*ast.MapType); ok {
				return true
			}
			if _, ok := literal.Type.(*ast.ArrayType); ok {
				return true
			}
		}
	}
	return false
}

// isRegistrationName recognises conventional top-level registries that may be consumed indirectly.
//
// Reports true when the lower-cased name contains register, registry, handlers, routes, checks or rules, and false otherwise.
// Matching is by substring, so a name such as checksumTable also counts as a registry.
func isRegistrationName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "register") ||
		strings.Contains(lower, "registry") ||
		strings.Contains(lower, "handlers") ||
		strings.Contains(lower, "routes") ||
		strings.Contains(lower, "checks") ||
		strings.Contains(lower, "rules")
}

// genDeclUsesIota reports whether any value in a const group uses iota.
// decl is the const group whose value expressions are searched for an iota identifier; a spec with no values adds nothing.
func genDeclUsesIota(decl *ast.GenDecl) bool {
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, value := range valueSpec.Values {
			if exprUsesIdent(value, "iota") {
				return true
			}
		}
	}
	return false
}

// exprUsesIdent reports whether expr contains an identifier with the supplied name.
func exprUsesIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok && ident.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}
