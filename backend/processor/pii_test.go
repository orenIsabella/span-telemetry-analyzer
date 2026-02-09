package processor

import (
	"testing"

	"github.com/orenisabella/span-telemetry-analyzer/models"
)

func TestDetectPIIs_Network_Bodies(t *testing.T) {
	attrs := map[string]string{
		"ebpf.http.req_body":  `{"email":"a@b.com","phone":"+972-54-123-4567","password":"secret","token":"abc.def.ghi","credit_card":{"number":"4532015112830366","expiry":"12/25","cvv":"123"}}`,
		"ebpf.http.resp_body": `{}`,
	}

	got := detectPIIs("NETWORK", attrs)

	want := []models.PIIType{
		models.PIICreditCard,
		models.PIIEmail,
		models.PIIPhone,
		models.PIIPassword,
		models.PIIAuthToken,
	}

	if len(got) != len(want) {
		t.Fatalf("unexpected PII count: got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected PIIs order/content: got=%v want=%v", got, want)
		}
	}
}

func TestMergePIIs_KeepsPasswordAndToken(t *testing.T) {
	existing := []models.PIIType{models.PIIPassword}
	incoming := []models.PIIType{models.PIIAuthToken, models.PIIEmail}

	got := mergePIIs(existing, incoming)

	want := []models.PIIType{
		models.PIIEmail,
		models.PIIPassword,
		models.PIIAuthToken,
	}

	if len(got) != len(want) {
		t.Fatalf("unexpected merged PII count: got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected merged PIIs order/content: got=%v want=%v", got, want)
		}
	}
}

func TestLuhnValid(t *testing.T) {
	// Valid Visa test number (commonly used for testing)
	if !luhnValid("4532015112830366") {
		t.Fatalf("expected valid luhn")
	}
	// One digit changed => invalid
	if luhnValid("4532015112830367") {
		t.Fatalf("expected invalid luhn")
	}
}
