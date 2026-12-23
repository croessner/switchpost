package cleanup

import "time"

// gen is the part of the role's configuration that a reload may change
// (M3.6 WP-1): the before_queue stage with its Lua runtime, the
// transaction limits and the handoff timeout (queue.handoff_timeout,
// next_transaction like in receive). Each message pins the generation current when it
// begins and keeps it to its outcome; a replaced generation closes its
// policy once its last message ended (ARCHITECTURE "Confirmed reload
// contract").
type gen struct {
	policy        *Policy
	signing       *signing
	maxRecipients int
	stagingMax    int64
	handoff       time.Duration
	beforeQueue   time.Duration // smtpd.timeouts, 0: half the handoff only
}
