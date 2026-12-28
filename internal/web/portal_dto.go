package web

import (
	"time"

	"whiteprivatedns/internal/service"
)

// portalClientDTO is the ONLY shape of a subscriber record the public
// portal/subscription JSON may carry (round 30). It is an explicit
// whitelist, built field by field: the handlers used to serialise the
// whole stored record (service.ClientView embeds database.Client) with
// only register_secret and note blanked, so every internal field added
// to the record — token, UUID, owner reseller id, node id, the bound-IP
// list, custom policies, traffic-cycle internals, the bulk-renew
// idempotency marker — silently rode out to anyone holding the portal
// link. With a DTO, a new stored field is private by default and only
// reaches a subscriber when someone adds it here on purpose.
//
// Deliberately absent: token and register_secret (credentials; the
// secret appears only for the authenticated owner session fetching
// delivery links, via includeRegisterSecret), uuid (resolver identity),
// note (operator's private comment), allowed_ips (the subscriber's
// bound addresses — the page shows the detected address and whether it
// is bound, never the whole list), owner_reseller_id / node_id (tenant
// and node internals; a reseller buyer must not learn the master
// structure), custom_policies and the traffic-cycle anchor/count
// internals (the page renders display labels and the computed
// next_traffic_reset instead).
type portalClientDTO struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Enabled           bool       `json:"enabled"`
	ServiceSuspended  bool       `json:"service_suspended,omitempty"`
	ExpiresAt         time.Time  `json:"expires_at"`
	TrafficLimitGB    float64    `json:"traffic_limit_gb"`
	TrafficUsedBytes  uint64     `json:"traffic_used_bytes"`
	TrafficResetCycle string     `json:"traffic_reset_cycle"`
	NextTrafficReset  *time.Time `json:"next_traffic_reset,omitempty"`
	QuotaExceeded     bool       `json:"quota_exceeded"`
	ProfilePlan       string     `json:"profile_plan"`
	MaxClients        int        `json:"max_clients"`

	// RegisterSecret is present only when includeRegisterSecret is
	// true: the authenticated owner session's copy-card fetch. A
	// public portal caller never receives the key at all.
	RegisterSecret string `json:"register_secret,omitempty"`
}

// portalClientDTOFrom projects a decorated client view onto the public
// whitelist. includeRegisterSecret is the one authenticated exception
// (owner delivery-link fetch); every public caller passes false.
func portalClientDTOFrom(view service.ClientView, includeRegisterSecret bool) portalClientDTO {
	dto := portalClientDTO{
		ID:                view.ID,
		Name:              view.Name,
		Enabled:           view.Enabled,
		ServiceSuspended:  view.ServiceSuspended,
		ExpiresAt:         view.ExpiresAt,
		TrafficLimitGB:    view.TrafficLimitGB,
		TrafficUsedBytes:  view.TrafficUsedBytes,
		TrafficResetCycle: view.TrafficResetCycle,
		NextTrafficReset:  view.NextTrafficReset,
		QuotaExceeded:     view.QuotaExceeded,
		ProfilePlan:       view.ProfilePlan,
		MaxClients:        view.MaxClients,
	}
	if includeRegisterSecret {
		dto.RegisterSecret = view.RegisterSecret
	}
	return dto
}
