package detector

import (
	"reflect"
	"testing"
)

// FuzzPreCheckLossless proves that enabling the O(1) preCheck fast-path produces
// byte-for-byte identical Findings compared to running all 14 built-in regexes unconditionally.
func FuzzPreCheckLossless(f *testing.F) {
	seeds := []string{
		"",
		"TX-2",
		"42.50",
		"4532-0151-1283-0366",
		"5078-0300-0000-0003",
		"9682-0100-0000-0005",
		"EG380019000500000000263180002",
		"DE89 3704 0044 0532 0130 00",
		"ahmed.gomaa@nbk.com",
		"u_394674f509aa11bb22cc33dd44ee55ff@anon.invalid",
		"30105150101234",
		"01012345678",
		"+20 10-1234-5678",
		"AKIA9F4K2M8P7Q3X5W2Z",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"sk_live_9fK2mQp8xL4vN7wR3zT6",
		"AB 12 34 56 C",
		"412-88-3921",
		"NBEGEGCXXXX",
		"-----BEGIN RSA PRIVATE KEY-----",
		"postgres://etl_ro:S3cur3Pass99@db.bank.eg:5432/aml",
		"185.199.108.153",
		"192.168.1.1",
		"تحويل بنكي EG380019000500000000263180002 من ahmed@bank.eg هاتف 010-1234-5678",
		"الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤ وموبايل ٠١٠١٢٣٤٥٦٧٨ وكارت ٤٥٣٢-٠١٥١-١٢٨٣-٠٣٦٦",
		"کد ملی ۳۰۱۰۵۱۵۰۱۰۱۲۳۴ شماره ۰۱۰۱۲۳۴۵۶۷۸ کارت ۴۵۳۲-۰۱۵۱-۱۲۸۳-۰۳۶۶",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	eng := DefaultEngine()
	f.Fuzz(func(t *testing.T, input string) {
		gotFast := eng.scan(input, true)
		gotFull := eng.scan(input, false)
		if !reflect.DeepEqual(gotFast, gotFull) {
			t.Fatalf("preCheck diverged on input %q!\nwith preCheck:    %+v\nwithout preCheck: %+v", input, gotFast, gotFull)
		}
	})
}
