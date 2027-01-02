// Package report renders gruff-go analysis results into output formats.
//
// This file holds the indented JSON writer shared by the JSON-shaped reporters.
// Analysis reports keep the HTML escaping used by their custom JSON encoding.
package report

import (
	"encoding/json"
	"io"

	"github.com/blundergoat/gruff-go/internal/analysis"
	"github.com/blundergoat/gruff-go/internal/finding"
)

// WriteJSON encodes value as indented JSON, preserving the escaping of the analysis envelope and other custom marshalers.
//
// It writes the encoding to writer with two-space indentation, no line prefix, and a trailing newline.
// It returns an error when value cannot be marshalled to JSON or when the write to writer fails, and nil otherwise.
func WriteJSON(writer io.Writer, value any) error {
	// Encoding the envelope itself skips one full copy of the report; its marshaler escapes HTML, so this encoder keeps doing so.
	if scan, ok := value.(analysis.Report); ok {
		if envelope, err := scan.MachineEnvelope(); err == nil {
			if items, ok := envelope["findings"].([]finding.Finding); ok {
				envelope["findings"] = finding.MachineObjects(items)
			}
			encoder := json.NewEncoder(writer)
			encoder.SetIndent("", "  ")
			return encoder.Encode(envelope)
		}
	}
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
