package agent

import (
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// isRule: the line of dashes under the headers.
func isRule(l string) bool {
	l = strings.TrimSpace(l)
	return len(l) >= 10 && strings.Trim(l, "-") == ""
}

// looksLikeVersion tells the version in a column from the words that a
// search ("Tag: editor", "Moniker: vlc") or a source ("winget") has there.
func looksLikeVersion(v string) bool {
	return strings.ContainsAny(v, "0123456789") && !strings.Contains(v, ":")
}

// cells spreads a line over the cells of a console, which winget pads its
// columns by: a Chinese, Japanese or Korean character takes two (the second
// is filled with 0).
func cells(l string) []rune {
	out := make([]rune, 0, len(l))
	for _, r := range l {
		out = append(out, r)
		if wideRune(r) {
			out = append(out, 0)
		}
	}
	return out
}

func cellText(c []rune) string {
	return strings.TrimSpace(strings.ReplaceAll(string(c), "\x00", ""))
}

func wideRune(r rune) bool {
	return r >= 0x1100 && r <= 0x115f || r >= 0x2e80 && r <= 0xa4cf && r != 0x303f || r >= 0xac00 && r <= 0xd7a3 || r >= 0xf900 && r <= 0xfaff ||
		r >= 0xfe30 && r <= 0xfe6f || r >= 0xff00 && r <= 0xff60 || r >= 0xffe0 && r <= 0xffe6 || r >= 0x1f300 && r <= 0x1faff || r >= 0x20000 && r <= 0x3fffd
}

// parseWingetTable reads the first table of winget output. Columns start
// where the header names them; a name longer than its column pushes the
// rest of that row to the right, so the row's columns are shifted by as
// much as its ID starts late. Columns may be empty (no newer version).
func parseWingetTable(out string) []proto.WingetPackage {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if j := strings.LastIndexByte(l, '\r'); j >= 0 { // progress spinners
			lines[i] = l[j+1:]
		}
	}
	head := -1
	for i := 0; i+1 < len(lines); i++ {
		if len(strings.Fields(lines[i])) >= 2 && isRule(lines[i+1]) {
			head = i
			break
		}
	}
	if head < 0 {
		return nil
	}
	hdr := cells(strings.TrimLeft(lines[head], " "))
	type col struct {
		name  string
		start int
	}
	var cols []col
	for i := 0; i < len(hdr); i++ {
		if hdr[i] != ' ' && (i == 0 || hdr[i-1] == ' ') {
			j := i
			for j < len(hdr) && hdr[j] != ' ' {
				j++
			}
			cols = append(cols, col{cellText(hdr[i:j]), i})
		}
	}
	// The headers are in the language of Windows, the order is always the
	// same: name, ID, version, then what is available (in a search the match
	// instead) and the source.
	if len(cols) < 2 {
		return nil
	}
	var pkgs []proto.WingetPackage
	for _, l := range lines[head+2:] {
		row := cells(l)
		if strings.TrimSpace(l) == "" || len(row) <= cols[1].start {
			break
		}
		// Where does the ID really start?
		idAt := cols[1].start
		if row[idAt-1] != ' ' {
			for idAt < len(row) && row[idAt] != ' ' {
				idAt++
			}
			for idAt < len(row) && row[idAt] == ' ' {
				idAt++
			}
		}
		shift := idAt - cols[1].start
		field := func(k int) string {
			from := cols[k].start + shift
			to := len(row)
			if k+1 < len(cols) {
				to = min(cols[k+1].start+shift, len(row))
			}
			if from >= len(row) || from >= to {
				return ""
			}
			return cellText(row[from:to])
		}
		p := proto.WingetPackage{Name: cellText(row[:idAt])}
		for k := 1; k < len(cols); k++ {
			switch k {
			case 1:
				p.ID = field(k)
			case 2:
				p.Version = field(k)
			case 3:
				if v := field(k); looksLikeVersion(v) {
					p.Available = v
				}
			}
		}
		if !proto.ValidWingetID(p.ID) {
			break // a summary line such as "7 upgrades available."
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}
