package verify

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	ReasonWrongColumnCount = "wrong_column_count"
	ReasonMissingField     = "missing_field"
	ReasonBadDate          = "bad_date"
	ReasonBadQuantity      = "bad_quantity"
	ReasonBadPrice         = "bad_price"
	ReasonDuplicateOrderID = "duplicate_order_id"

	MaxTemplateBytes     = 8192
	MaxFilledReportBytes = 65536
)

var expectedHeader = []string{"order_id", "date", "region", "product", "quantity", "unit_price"}

var requiredPlaceholders = []string{"rows_in", "rows_kept", "rows_dropped", "total"}
var allowedPlaceholders = map[string]bool{
	"rows_in":      true,
	"rows_kept":    true,
	"rows_dropped": true,
	"total":        true,
	"by_region":    true,
	"by_month":     true,
}

// CleanRow represents one validated sales row with money stored as integer paise.
type CleanRow struct {
	OrderID   string `json:"order_id"`
	Date      string `json:"date"`
	Region    string `json:"region"`
	Product   string `json:"product"`
	Quantity  int64  `json:"quantity"`
	UnitPaise int64  `json:"unit_paise"`
}

// CleanResult is the canonical output of the clean step.
type CleanResult struct {
	CleanCSV        string         `json:"clean_csv"`
	RowsIn          int            `json:"rows_in"`
	Kept            int            `json:"kept"`
	DroppedTotal    int            `json:"dropped_total"`
	DroppedByReason map[string]int `json:"dropped_by_reason"`
}

// Stats holds exact integer-paise sales totals computed from cleaned rows.
type Stats struct {
	RowsIn          int              `json:"rows_in"`
	Kept            int              `json:"kept"`
	DroppedTotal    int              `json:"dropped_total"`
	DroppedByReason map[string]int   `json:"dropped_by_reason"`
	TotalPaise      int64            `json:"total_paise"`
	ByRegion        map[string]int64 `json:"by_region"`
	ByMonth         map[string]int64 `json:"by_month"`
}

// FormatPaise renders integer paise as exact rupees without floating point arithmetic.
func FormatPaise(paise int64) string {
	sign := ""
	v := uint64(paise)
	if paise < 0 {
		sign = "-"
		v = uint64(-paise)
	}
	return fmt.Sprintf("%s₹%d.%02d", sign, v/100, v%100)
}

func parsePositiveInt64(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// parseRupeesToPaise parses a strictly positive decimal rupee string with at most 2 decimals.
// Rejects floats, scientific notation, currency symbols, signs, leading/trailing dots, and zero.
func parseRupeesToPaise(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, false
	}
	wholeStr := parts[0]
	if wholeStr == "" {
		return 0, false
	}
	for i := 0; i < len(wholeStr); i++ {
		if wholeStr[i] < '0' || wholeStr[i] > '9' {
			return 0, false
		}
	}
	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil || whole < 0 {
		return 0, false
	}
	frac := int64(0)
	if len(parts) == 2 {
		fracStr := parts[1]
		if len(fracStr) == 0 || len(fracStr) > 2 {
			return 0, false
		}
		for i := 0; i < len(fracStr); i++ {
			if fracStr[i] < '0' || fracStr[i] > '9' {
				return 0, false
			}
		}
		if len(fracStr) == 1 {
			fracStr += "0"
		}
		frac, err = strconv.ParseInt(fracStr, 10, 64)
		if err != nil {
			return 0, false
		}
	}
	if whole > (math.MaxInt64-frac)/100 {
		return 0, false
	}
	paise := whole*100 + frac
	if paise <= 0 {
		return 0, false
	}
	return paise, true
}

// ValidateCSVHeader checks that rawCSV has the exact expected 6-column header.
func ValidateCSVHeader(rawCSV string) error {
	trimmed := strings.TrimPrefix(rawCSV, "\xef\xbb\xbf")
	if strings.TrimSpace(trimmed) == "" {
		return errors.New("CSV input is empty")
	}
	r := csv.NewReader(strings.NewReader(trimmed))
	r.FieldsPerRecord = -1
	hdr, err := r.Read()
	if err != nil {
		return fmt.Errorf("read CSV header: %w", err)
	}
	if len(hdr) != len(expectedHeader) {
		return fmt.Errorf("invalid CSV header column count %d (want %d)", len(hdr), len(expectedHeader))
	}
	for i := range expectedHeader {
		if strings.TrimSpace(hdr[i]) != expectedHeader[i] {
			return fmt.Errorf("invalid CSV header column %d: got %q, want %q", i, hdr[i], expectedHeader[i])
		}
	}
	return nil
}

// CleanCSV validates and filters rawCSV in deterministic drop precedence:
// wrong_column_count -> missing_field -> bad_date -> bad_quantity -> bad_price -> duplicate_order_id.
// Only otherwise-valid rows reserve order_id (keeping the first occurrence).
func CleanCSV(rawCSV string) (CleanResult, []CleanRow, error) {
	if err := ValidateCSVHeader(rawCSV); err != nil {
		return CleanResult{}, nil, err
	}
	trimmed := strings.TrimPrefix(rawCSV, "\xef\xbb\xbf")
	r := csv.NewReader(strings.NewReader(trimmed))
	r.FieldsPerRecord = -1

	// Skip validated header row.
	if _, err := r.Read(); err != nil {
		return CleanResult{}, nil, err
	}

	seen := make(map[string]bool)
	dropped := make(map[string]int)
	var keptRows []CleanRow
	rowsIn := 0
	droppedTotal := 0

	drop := func(reason string) {
		dropped[reason]++
		droppedTotal++
	}

	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return CleanResult{}, nil, fmt.Errorf("parse CSV row %d: %w", rowsIn+2, err)
		}
		rowsIn++

		if len(rec) != 6 {
			drop(ReasonWrongColumnCount)
			continue
		}
		for i := range rec {
			rec[i] = strings.TrimSpace(rec[i])
		}
		if rec[0] == "" || rec[1] == "" || rec[2] == "" || rec[3] == "" || rec[4] == "" || rec[5] == "" {
			drop(ReasonMissingField)
			continue
		}
		if len(rec[1]) != 10 {
			drop(ReasonBadDate)
			continue
		}
		if _, err := time.Parse("2006-01-02", rec[1]); err != nil {
			drop(ReasonBadDate)
			continue
		}
		qty, ok := parsePositiveInt64(rec[4])
		if !ok {
			drop(ReasonBadQuantity)
			continue
		}
		unitPaise, ok := parseRupeesToPaise(rec[5])
		if !ok {
			drop(ReasonBadPrice)
			continue
		}
		if qty > math.MaxInt64/unitPaise {
			drop(ReasonBadQuantity)
			continue
		}
		if seen[rec[0]] {
			drop(ReasonDuplicateOrderID)
			continue
		}
		seen[rec[0]] = true
		keptRows = append(keptRows, CleanRow{
			OrderID:   rec[0],
			Date:      rec[1],
			Region:    rec[2],
			Product:   rec[3],
			Quantity:  qty,
			UnitPaise: unitPaise,
		})
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(expectedHeader); err != nil {
		return CleanResult{}, nil, err
	}
	for _, row := range keptRows {
		unitStr := fmt.Sprintf("%d.%02d", row.UnitPaise/100, row.UnitPaise%100)
		if err := w.Write([]string{row.OrderID, row.Date, row.Region, row.Product, strconv.FormatInt(row.Quantity, 10), unitStr}); err != nil {
			return CleanResult{}, nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return CleanResult{}, nil, err
	}

	return CleanResult{
		CleanCSV:        buf.String(),
		RowsIn:          rowsIn,
		Kept:            len(keptRows),
		DroppedTotal:    droppedTotal,
		DroppedByReason: dropped,
	}, keptRows, nil
}

// ComputeStats computes exact integer-paise totals from cleaned rows and CleanResult accounting.
func ComputeStats(clean CleanResult, rows []CleanRow) (Stats, error) {
	byRegion := make(map[string]int64)
	byMonth := make(map[string]int64)
	var total int64

	for _, row := range rows {
		if row.Quantity <= 0 || row.UnitPaise <= 0 || row.Quantity > math.MaxInt64/row.UnitPaise {
			return Stats{}, fmt.Errorf("invalid row math for %q", row.OrderID)
		}
		line := row.Quantity * row.UnitPaise
		if total > math.MaxInt64-line {
			return Stats{}, errors.New("total paise overflow")
		}
		total += line
		byRegion[row.Region] += line
		month := row.Date
		if len(month) >= 7 {
			month = month[:7]
		}
		byMonth[month] += line
	}
	droppedCopy := make(map[string]int, len(clean.DroppedByReason))
	maps.Copy(droppedCopy, clean.DroppedByReason)

	return Stats{
		RowsIn:          clean.RowsIn,
		Kept:            clean.Kept,
		DroppedTotal:    clean.DroppedTotal,
		DroppedByReason: droppedCopy,
		TotalPaise:      total,
		ByRegion:        byRegion,
		ByMonth:         byMonth,
	}, nil
}

// CompareCleanResults checks exact equality between claimed and hub-recomputed CleanResult.
func CompareCleanResults(got, want CleanResult) error {
	if got.RowsIn != want.RowsIn {
		return fmt.Errorf("rows_in mismatch: got %d, want %d", got.RowsIn, want.RowsIn)
	}
	if got.Kept != want.Kept {
		return fmt.Errorf("kept mismatch: got %d, want %d", got.Kept, want.Kept)
	}
	if got.DroppedTotal != want.DroppedTotal {
		return fmt.Errorf("dropped_total mismatch: got %d, want %d", got.DroppedTotal, want.DroppedTotal)
	}
	if !maps.Equal(got.DroppedByReason, want.DroppedByReason) {
		return fmt.Errorf("dropped_by_reason mismatch: got %v, want %v", got.DroppedByReason, want.DroppedByReason)
	}
	if got.CleanCSV != want.CleanCSV {
		return errors.New("clean_csv content does not match hub recomputation")
	}
	return nil
}

// CompareStats checks exact equality between claimed and hub-recomputed Stats.
func CompareStats(got, want Stats) error {
	if got.RowsIn != want.RowsIn || got.Kept != want.Kept || got.DroppedTotal != want.DroppedTotal {
		return fmt.Errorf("row count mismatch: got (%d/%d/%d), want (%d/%d/%d)",
			got.RowsIn, got.Kept, got.DroppedTotal, want.RowsIn, want.Kept, want.DroppedTotal)
	}
	if !maps.Equal(got.DroppedByReason, want.DroppedByReason) {
		return fmt.Errorf("dropped_by_reason mismatch: got %v, want %v", got.DroppedByReason, want.DroppedByReason)
	}
	if got.TotalPaise != want.TotalPaise {
		return fmt.Errorf("total_paise mismatch: got %d, want %d", got.TotalPaise, want.TotalPaise)
	}
	if !maps.Equal(got.ByRegion, want.ByRegion) {
		return fmt.Errorf("by_region mismatch: got %v, want %v", got.ByRegion, want.ByRegion)
	}
	if !maps.Equal(got.ByMonth, want.ByMonth) {
		return fmt.Errorf("by_month mismatch: got %v, want %v", got.ByMonth, want.ByMonth)
	}
	return nil
}

func formatGroupedPaise(m map[string]int64) string {
	if len(m) == 0 {
		return "none"
	}
	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, FormatPaise(m[k])))
	}
	return strings.Join(parts, ", ")
}

// VerifyAndFillReport validates a reporter prose template (non-empty, zero digits,
// valid placeholders only, all required placeholders present) and substitutes hub-verified values.
func VerifyAndFillReport(tmpl string, stats Stats) (string, error) {
	if strings.TrimSpace(tmpl) == "" {
		return "", errors.New("report template is empty")
	}
	if len(tmpl) > MaxTemplateBytes {
		return "", fmt.Errorf("report template exceeds %d bytes", MaxTemplateBytes)
	}
	for _, r := range tmpl {
		if unicode.IsNumber(r) {
			return "", fmt.Errorf("report template contains forbidden numeric character %q", r)
		}
	}

	values := map[string]string{
		"rows_in":      strconv.Itoa(stats.RowsIn),
		"rows_kept":    strconv.Itoa(stats.Kept),
		"rows_dropped": strconv.Itoa(stats.DroppedTotal),
		"total":        FormatPaise(stats.TotalPaise),
		"by_region":    formatGroupedPaise(stats.ByRegion),
		"by_month":     formatGroupedPaise(stats.ByMonth),
	}

	seen := make(map[string]bool)
	var out strings.Builder
	for i := 0; i < len(tmpl); i++ {
		ch := tmpl[i]
		if ch == '}' {
			return "", errors.New("unmatched closing brace in report template")
		}
		if ch != '{' {
			if out.Len()+1 > MaxFilledReportBytes {
				return "", fmt.Errorf("filled report exceeds %d bytes", MaxFilledReportBytes)
			}
			out.WriteByte(ch)
			continue
		}
		end := strings.IndexByte(tmpl[i+1:], '}')
		if end < 0 {
			return "", errors.New("unclosed placeholder brace in report template")
		}
		name := tmpl[i+1 : i+1+end]
		if name == "" || strings.ContainsAny(name, "{ \t\r\n") {
			return "", fmt.Errorf("invalid placeholder {%s}", name)
		}
		if !allowedPlaceholders[name] {
			return "", fmt.Errorf("unknown placeholder {%s}", name)
		}
		seen[name] = true
		val := values[name]
		if out.Len()+len(val) > MaxFilledReportBytes {
			return "", fmt.Errorf("filled report exceeds %d bytes", MaxFilledReportBytes)
		}
		out.WriteString(val)
		i += end + 1
	}

	for _, req := range requiredPlaceholders {
		if !seen[req] {
			return "", fmt.Errorf("missing required placeholder {%s}", req)
		}
	}
	return out.String(), nil
}
