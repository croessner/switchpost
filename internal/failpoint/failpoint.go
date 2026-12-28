// Package failpoint ends a role program at a named point, for crash
// tests of the multi-process acceptance (M1.4). Only binaries built with
// the build tag "failpoints" act on it; release builds compile Hit to
// nothing.
package failpoint

// Env names the point at which a failpoints build kills itself.
const Env = "SWITCHPOST_FAILPOINT"

// Points used by the acceptance tests.
const (
	// QueueBeforeReleaseRecord: the content is stored, the release is not
	// durable. FileQueueStore: renamed into place and synced, the release
	// record not written. PostgreSQLQueueStore: the release transaction is
	// complete, its commit not sent.
	QueueBeforeReleaseRecord = "queue.before_release_record"
	// QueueAfterPublish: the release record is durable, the reply to
	// cleanup is not sent.
	QueueAfterPublish = "queue.after_publish"
	// CleanupBeforePublish: receive's end frame matched, Publish is not
	// sent.
	CleanupBeforePublish = "cleanup.before_publish"
	// CleanupAfterRelease: the queue answered Released, receive has no
	// answer yet.
	CleanupAfterRelease = "cleanup.after_release"
	// JMAPAfterHandoff: the submission instance answered the JMAP submission
	// server, which has not recorded it.
	JMAPAfterHandoff = "jmap.after_handoff"
)
