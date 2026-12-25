package service

import (
	"slices"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// Round 9: a sales-bot buyer gets game downloads open by default,
// like the host panel (download_enabled default open). The bot
// provisions with the bare plan keys and its tg-order:/tg-trial:
// note marker; an admin-created client keeps the form switch
// exactly as sent, including off.
func TestRound9BotBuyerDownloadsDefaultOpen(t *testing.T) {
	svc, _, cleanup := setupClientFixture(t)
	defer cleanup()

	planKeys := matcher.PlanPolicyKeys(matcher.PlanGaming)

	bot, err := svc.ProvisionClient(CreateClientRequest{
		Name: "tg-42", Days: 30,
		Note:           "tg-order:ord1 tg:42 profile:gaming plan:p1",
		CustomPolicies: slices.Clone(planKeys),
		ProfilePlan:    matcher.PlanGaming,
	})
	if err != nil {
		t.Fatalf("ProvisionClient bot: %v", err)
	}
	if !slices.Contains(bot.CustomPolicies, "enable_downloads") {
		t.Errorf("bot buyer policies = %v, want enable_downloads appended", bot.CustomPolicies)
	}

	trial, err := svc.ProvisionClient(CreateClientRequest{
		Name: "trial tg-43", Days: 1,
		Note:           "tg-trial:43 profile:gaming",
		CustomPolicies: slices.Clone(planKeys),
		ProfilePlan:    matcher.PlanGaming,
	})
	if err != nil {
		t.Fatalf("ProvisionClient trial: %v", err)
	}
	if !slices.Contains(trial.CustomPolicies, "enable_downloads") {
		t.Errorf("trial policies = %v, want enable_downloads appended", trial.CustomPolicies)
	}

	// Admin-created with the switch off: stored exactly as sent.
	admin, err := svc.ProvisionClient(CreateClientRequest{
		Name: "manual", Days: 30,
		CustomPolicies: slices.Clone(planKeys),
		ProfilePlan:    matcher.PlanGaming,
	})
	if err != nil {
		t.Fatalf("ProvisionClient admin: %v", err)
	}
	if slices.Contains(admin.CustomPolicies, "enable_downloads") {
		t.Errorf("admin client policies = %v, switch off must stay off", admin.CustomPolicies)
	}

	// A bot renewal rewrites policies to the bare plan keys; the
	// open downloads switch survives that reset.
	renewal := slices.Clone(planKeys)
	enabled, profile := true, matcher.PlanGaming
	updated, err := svc.UpdateClient(bot.ID, UpdateClientRequest{
		Enabled: &enabled, ProfilePlan: &profile, CustomPolicies: &renewal,
	})
	if err != nil {
		t.Fatalf("UpdateClient renewal: %v", err)
	}
	if !slices.Contains(updated.CustomPolicies, "enable_downloads") {
		t.Errorf("after bot renewal policies = %v, downloads must stay open", updated.CustomPolicies)
	}

	// An admin edit (name/uuid/note present) closing the switch
	// closes it, and a later bot renewal does not reopen it.
	name, note := "tg-42", bot.Note
	closed := slices.Clone(planKeys)
	updated, err = svc.UpdateClient(bot.ID, UpdateClientRequest{
		Name: &name, Note: &note, CustomPolicies: &closed,
	})
	if err != nil {
		t.Fatalf("UpdateClient admin edit: %v", err)
	}
	if slices.Contains(updated.CustomPolicies, "enable_downloads") {
		t.Errorf("admin edit policies = %v, switch must close", updated.CustomPolicies)
	}
	renewal2 := slices.Clone(planKeys)
	updated, err = svc.UpdateClient(bot.ID, UpdateClientRequest{
		Enabled: &enabled, ProfilePlan: &profile, CustomPolicies: &renewal2,
	})
	if err != nil {
		t.Fatalf("UpdateClient renewal 2: %v", err)
	}
	if slices.Contains(updated.CustomPolicies, "enable_downloads") {
		t.Errorf("renewal after admin close reopened downloads: %v", updated.CustomPolicies)
	}
}
