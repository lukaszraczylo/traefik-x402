package traefikx402

import "testing"

func TestShouldSendTelemetry(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    bool
	}{
		{"empty stays silent", "", false},
		{"dev sentinel stays silent", devPluginVersion, false},
		{"stamped release sends", "1.2.3", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldSendTelemetry(tt.version); got != tt.want {
				t.Errorf("shouldSendTelemetry(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestCommittedVersionIsDevSentinel(t *testing.T) {
	if pluginVersion != devPluginVersion {
		t.Errorf("pluginVersion = %q, want %q: never commit a stamped version", pluginVersion, devPluginVersion)
	}
}

func TestStartupTelemetryIsSafeToRepeat(t *testing.T) {
	for range 3 {
		sendStartupTelemetry()
	}
}
