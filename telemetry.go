package traefikx402

import (
	"sync"

	telemetry "github.com/lukaszraczylo/oss-telemetry"
)

// telemetryProjectName also sets the opt-out variable TRAEFIK_X402_DISABLE_TELEMETRY.
const telemetryProjectName = "traefik-x402"

// telemetryStartupOnce limits the ping to one per process; Traefik calls New once per route.
var telemetryStartupOnce sync.Once

func sendStartupTelemetry() {
	telemetryStartupOnce.Do(func() {
		if !shouldSendTelemetry(pluginVersion) {
			return
		}
		telemetry.Send(telemetryProjectName, pluginVersion)
	})
}

// shouldSendTelemetry is false for unstamped builds, so checkouts and tests never ping.
func shouldSendTelemetry(version string) bool {
	return version != "" && version != devPluginVersion
}
