package web

import "testing"

// Round 57: extra admins are operators (orders/tickets),
// not owners. The money/destination/takeover callbacks and
// typed flows must be main-admin only; order/ticket/support
// surfaces stay open to them.
func TestRound57ExtraAdminGate(t *testing.T) {
	for _, data := range []string{
		"adm:alert:here", "adm:alert:code", "adm:edit:card",
		"adm:edit:price:p1", "adm:gwfield:zarinpal:merchant",
		"adm:gwtoggle:zarinpal", "adm:coupon:new",
		"adm:coupon:delete:X", "adm:commission",
		"adm:walletadj", "adm:wallettoggle", "adm:broadcast",
		"adm:broadcast:send", "adm:backup:go",
		"adm:panelproduct:toggle:p1", "adm:block:go:5",
	} {
		if !mainAdminOnlyCallback(data) {
			t.Errorf("%s must be main-admin only", data)
		}
	}
	for _, data := range []string{
		"adm:home", "adm:pending", "adm:requests", "adm:support",
		"adm:subs", "adm:users", "adm:reply:5", "adm:shop",
		"adm:tickets", "adm:ticket:5", "adm:ticketreply:5",
		"adm:ticketclose:5", "adm:settings",
	} {
		if mainAdminOnlyCallback(data) {
			t.Errorf("%s must stay open to extra admins", data)
		}
	}
	for _, kind := range []string{
		"card_number", "card_holder", "price", "contact",
		"broadcast", "gw_field", "coupon_code", "commission",
		"panel_offer_days", "wallet_adj_amount",
	} {
		if !mainAdminOnlyInputKind(kind) {
			t.Errorf("input kind %s must be main-admin only", kind)
		}
	}
	for _, kind := range []string{"reply", "ticket_reply", ""} {
		if mainAdminOnlyInputKind(kind) {
			t.Errorf("input kind %q must stay open to extra admins", kind)
		}
	}
}
