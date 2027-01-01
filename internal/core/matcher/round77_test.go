package matcher

import "testing"

// Round 77: Xbox/Minecraft sign-in starts at Microsoft's
// two login hosts, outside every zone the Xbox preset
// claimed. Exact hosts only -- the surrounding mail/Office/
// work-tenant zones stay direct, and another game's plan
// does not inherit them.
func TestRound77XboxMicrosoftLoginHosts(t *testing.T) {
	m := NewMatcher()
	for _, d := range []string{
		"login.live.com",
		"login.microsoftonline.com",
		"login.microsoft.com",
		"user.auth.xboxlive.com",
		"xsts.auth.xboxlive.com",
		"api.minecraftservices.com",
	} {
		mustMatchClient(t, m, d,
			[]string{"enable_xbox"}, ActionProxy)
	}
	for _, d := range []string{
		"www.microsoft.com",
		"outlook.live.com",
		"account.microsoft.com",
	} {
		mustMatchClient(t, m, d,
			[]string{"enable_xbox"}, ActionDirect)
	}
	mustMatchClient(t, m, "login.live.com",
		[]string{"enable_playstation"}, ActionDirect)
	mustMatchClient(t, m, "login.microsoftonline.com",
		[]string{"enable_roblox"}, ActionDirect)
}
