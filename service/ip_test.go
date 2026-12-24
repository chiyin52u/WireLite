package service

import "testing"

func TestNextAddressSkipsServerAndUsed(t *testing.T) {
	got, err := NextAddress("10.8.0.0/24", "10.8.0.1", []string{"10.8.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "10.8.0.3" {
		t.Fatalf("got %s, want 10.8.0.3", got)
	}
}

func TestNextAddressExhausted(t *testing.T) {
	_, err := NextAddress("10.8.0.0/30", "10.8.0.1", []string{"10.8.0.2"})
	if err == nil {
		t.Fatal("expected exhausted pool")
	}
}
