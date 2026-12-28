package matcher

import "testing"

// Round 33: CoD Mobile config plane must be proxied.
func TestRound33CoDMobileConfigDomains(t *testing.T) {
	set := map[string]bool{}
	for _, d := range PresetCallOfDuty {
		set[d] = true
	}
	for _, want := range []string{
		"gcloud.qq.com", "*.gcloud.qq.com",
		"timi.qq.com", "*.timi.qq.com",
		"msdk.qq.com", "*.msdk.qq.com",
		"tpns.tencent.com", "*.tpns.tencent.com",
	} {
		if !set[want] {
			t.Errorf("PresetCallOfDuty missing %s", want)
		}
	}
}
