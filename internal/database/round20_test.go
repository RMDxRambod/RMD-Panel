package database

import "testing"

// Round 20 bug 11: after MaxClients is lowered below the
// registered count, the next registration trims to the cap.
func TestRound20RegisterIPTrimsAfterCapLowered(t *testing.T) {
	db := clientsFixture(t)
	const token = "wpdns_sub_cap_lowered"
	ips := []string{"198.51.100.50", "198.51.100.51", "198.51.100.52", "198.51.100.53"}
	if err := db.SaveClient(Client{ID: "r20cap", Name: "cap", Token: token,
		Enabled: true, MaxClients: 2, AllowedIPs: ips}); err != nil {
		t.Fatal(err)
	}
	// Already-present address: keeps it plus the newest other.
	if _, _, err := db.RegisterClientIP(token, "198.51.100.51"); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetClient("r20cap")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.AllowedIPs) != 2 || got.AllowedIPs[0] != "198.51.100.51" ||
		got.AllowedIPs[1] != "198.51.100.53" {
		t.Fatalf("after already-present trim = %v", got.AllowedIPs)
	}
	// New address over a lowered cap of 1: only the new one stays.
	got.MaxClients = 1
	got.AllowedIPs = ips
	if err := db.SaveClient(*got); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RegisterClientIP(token, "198.51.100.60"); err != nil {
		t.Fatal(err)
	}
	got, err = db.GetClient("r20cap")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.AllowedIPs) != 1 || got.AllowedIPs[0] != "198.51.100.60" {
		t.Fatalf("after new-IP trim = %v", got.AllowedIPs)
	}
}
