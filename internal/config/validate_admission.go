package config

// validateAdmission refuses a progress grace at or above the DATA read
// timeout (ARCHITECTURE "Guard settings"): the minimum rate would only
// start once the read had already timed out.
func validateAdmission(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		ic := c.Instances[name]
		if ic.Admission.MinDataBytesPerSecond > 0 && ic.Timeouts.Data > 0 && ic.Admission.ProgressGrace >= ic.Timeouts.Data {
			fail(CodeInvalidValue, Path{"core.instances", name, "smtpd.admission", "smtpd.progress_grace"}, "below smtpd.timeouts.data")
		}
	}
}
