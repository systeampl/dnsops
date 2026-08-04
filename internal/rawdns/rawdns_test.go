package rawdns

import (
	"testing"

	"github.com/miekg/dns"
)

func TestParseType(t *testing.T) {
	if _, err := parseType("A"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseType("PTR"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseType("CAA"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseType("BAD"); err == nil {
		t.Fatal("expected unsupported type error")
	}
}

func TestExchangeRetriesTruncatedUDPOverTCP(t *testing.T) {
	calls := []string{}
	resp, err := exchangeWithFallback(func(network string) (*dns.Msg, error) {
		calls = append(calls, network)
		if network == "udp" {
			return &dns.Msg{MsgHdr: dns.MsgHdr{Truncated: true}}, nil
		}
		return &dns.Msg{Answer: []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{"complete"},
		}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != "udp" || calls[1] != "tcp" {
		t.Fatalf("exchange calls = %v", calls)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("response = %+v", resp)
	}
}
