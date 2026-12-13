// Package rule defines gruff-go's rule registry and analysers.
//
// The parser-only security rules use this lookup to inspect helpers declared in another file of the same package.
// Returning the declaring file lets each rule resolve the imports used inside the helper.
package rule

import (
	"go/ast"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// samePackageFunc is a package-level function declaration and the file that declares it.
type samePackageFunc struct {
	decl *ast.FuncDecl
	file *ast.File
}

// findSamePackageFunc returns the declaration of the package-level function called name, from unit's file or a sibling file of the same package.
//
// ctx supplies the project's parsed files, and siblings are the ones samePackageSiblings returns; methods and functions without a body never match.
// It returns false when no such declaration exists, as for a helper imported from another package.
func findSamePackageFunc(unit parser.Unit, ctx Context, name string) (samePackageFunc, bool) {
	if found, ok := packageFuncDecl(unit.AST, name); ok {
		return found, true
	}
	for _, sibling := range samePackageSiblings(unit, ctx) {
		if found, ok := packageFuncDecl(sibling.AST, name); ok {
			return found, true
		}
	}
	return samePackageFunc{}, false
}

// packageFuncDecl returns the declaration of the receiver-less function called name that has a body in file, and false when file declares none.
func packageFuncDecl(file *ast.File, name string) (samePackageFunc, bool) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Body != nil && fn.Name.Name == name {
			return samePackageFunc{decl: fn, file: file}, true
		}
	}
	return samePackageFunc{}, false
}
