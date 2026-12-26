package reader

import (
	"io"
	"strings"
	"testing"
)

func TestCSVStream(t *testing.T) {
	// Include UTF-8 BOM on header to verify clean stripping.
	data := "\uFEFFid,email,notes\n1,ahmed@nbk.com,\"Transfer OK\"\n2,sara@bank.de,\"Card 4532-0151-1283-0366\"\n"
	stream, err := OpenStream(strings.NewReader(data), "auto", "transactions.csv")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	var records []Record
	for {
		rec, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next() error: %v", err)
		}
		records = append(records, rec)
	}

	if len(records) != 2 {
		t.Fatalf("expected 2 data rows, got %d", len(records))
	}
	if records[0].RowNum != 2 || records[0].Fields[0].Column != "id" || records[0].Fields[1].Value != "ahmed@nbk.com" {
		t.Errorf("unexpected first record: %+v", records[0])
	}
}

func TestJSONLStreamNestedPaths(t *testing.T) {
	data := `{"tx_id":"T1","customer":{"email":"ali@bank.eg","billing":{"iban":"EG380019000500000000263180002"}}}
{"tx_id":"T2","notes":["ok","call 01012345678"]}`

	stream, err := OpenStream(strings.NewReader(data), "jsonl", "events.jsonl")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	rec1, err := stream.Next()
	if err != nil {
		t.Fatalf("rec1 failed: %v", err)
	}
	foundIBAN := false
	for _, f := range rec1.Fields {
		if f.Column == "customer.billing.iban" && f.Value == "EG380019000500000000263180002" {
			foundIBAN = true
		}
	}
	if !foundIBAN {
		t.Errorf("expected nested path customer.billing.iban, got: %+v", rec1.Fields)
	}

	rec2, err := stream.Next()
	if err != nil {
		t.Fatalf("rec2 failed: %v", err)
	}
	foundNote := false
	for _, f := range rec2.Fields {
		if f.Column == "notes[1]" && strings.Contains(f.Value, "01012345678") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Errorf("expected array path notes[1], got: %+v", rec2.Fields)
	}
}

func TestTextStreamHandlesLinesOver64KB(t *testing.T) {
	// A 120KB line would crash bufio.Scanner with "token too long", but bufio.Reader handles it smoothly.
	hugeLine := strings.Repeat("a", 120*1024) + " email=ops@bank.de\nsecond line\n"
	stream, err := OpenStream(strings.NewReader(hugeLine), "text", "app.log")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	rec1, err := stream.Next()
	if err != nil {
		t.Fatalf("rec1 failed on >64KB line: %v", err)
	}
	if !strings.HasSuffix(rec1.Fields[0].Value, "email=ops@bank.de") {
		t.Errorf("unexpected huge line tail")
	}

	rec2, err := stream.Next()
	if err != nil {
		t.Fatalf("rec2 failed: %v", err)
	}
	if rec2.RowNum != 2 || rec2.Fields[0].Value != "second line" {
		t.Errorf("unexpected second line: %+v", rec2)
	}
}
