package config

import "maps"

// SchemaVersion identifies the configuration schema in config show and in
// the JSON output. It changes when a field's meaning or form changes.
const SchemaVersion = "m1.3-1"

// Config is the subset of the configuration format implemented in this
// build: what the local receive, cleanup, FileQueueStore and SMTP/LMTP
// delivery path of milestone M1 needs. Every other documented module or
// field is reported as not implemented, never ignored.
type Config struct {
	Postmaster string `cfg:"core.postmaster,format=address,maxlen=320,reload=next_session,view=receive"`

	// MaxGenerations bounds the configurations in use at once in a process, the
	// active one included; ReloadTimeout is how long a change may take to prepare
	// and to wait for an earlier one to end, and DrainTimeout how long that may
	// serve on before its sessions are asked to leave (M18).
	MaxGenerations int64    `cfg:"core.max_generations,min=2,max=64,default=3,reload=next_session,view=receive|cleanup|queue|deliver"`
	ReloadTimeout  Duration `cfg:"core.reload_timeout,min=1s,max=10m,default=30s,reload=next_session,view=receive|cleanup|queue|deliver"`
	DrainTimeout   Duration `cfg:"core.drain_timeout,min=1s,max=24h,default=5m,reload=next_session,view=receive|cleanup|queue|deliver"`

	LogFormat string `cfg:"logging.format,env,flag=log-format,enum=text|json,default=text,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|lookup|mcp|jmap"`
	LogLevel  string `cfg:"logging.level,env,flag=log-level,enum=debug|info|warn|error,default=info,reload=next_session,view=receive|cleanup|queue|deliver|tlsrpt|lookup|mcp|jmap"`

	// LogOutput is where the operational log goes: stderr, stdout, or a
	// directory with one file per role (M16.4).
	LogOutput string `cfg:"logging.output,maxlen=1024,default=stderr,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|lookup|mcp|jmap"`
	// TimingUnit is the unit of the times in it.
	TimingUnit string `cfg:"logging.timing_unit,enum=us|ms|s,default=us,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|lookup|mcp|jmap"`

	// SeriesBudget bounds the time series of a process; Buckets and
	// QueueBuckets are the histogram boundaries of short operations and of the
	// time in the queue, in seconds (M16.4).
	SeriesBudget int64    `cfg:"metrics.series_budget,min=1000,max=1000000,default=10000,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	Buckets      []string `cfg:"metrics.buckets_seconds,format=seconds,maxlen=16,max=20,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	QueueBuckets []string `cfg:"metrics.queue_buckets_seconds,format=seconds,maxlen=16,max=20,reload=restart,view=queue"`

	// ConditionSets are the shared lists rules may name; an instance's set
	// of the same type and name replaces one of them (M10.2).
	ConditionSets ConditionSets `cfg:"core.condition_sets,reload=next_session,view=receive"`

	Routes map[string]Route `cfg:"routing.routes,reload=next_attempt,view=queue|deliver"`
	// RoutingDefaults selects the route of external recipients; an
	// instance's own value replaces it.
	RoutingDefaults RoutingDefaults `cfg:"routing.defaults,reload=next_transaction,view=receive|queue"`

	PostgreSQL map[string]PostgreSQLProfile `cfg:"postgresql.profiles,reload=restart,view=queue|lookup|deliver|tlsrpt|jmap"`

	// Prometheus holds the scrape settings every role shares (M4.5 WP-4).
	Prometheus Prometheus `cfg:"prometheus.scrape,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`

	// OTLP export (M4.5 WP-4d, telemetry contract "Configuration
	// design"): every role pushes its registry over OTLP/HTTP with
	// Protobuf to otel.endpoint, independent of scraping. Trace and log
	// export follow in M7.1; otel.traces and otel.logs accept false only.
	OTelServiceName string            `cfg:"otel.service_name,maxlen=64,default=switchpost,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelResource    map[string]string `cfg:"otel.resource,maxlen=256,max=16,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelMetrics     bool              `cfg:"otel.metrics,default=false,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelTraces      bool              `cfg:"otel.traces,default=false,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelLogs        bool              `cfg:"otel.logs,default=false,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelInterval    Duration          `cfg:"otel.interval,min=1s,max=1h,default=30s,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	// OTelEndpoint is the collector's full OTLP/HTTP metrics URL, such as
	// https://collector.example.net:4318/v1/metrics.
	OTelEndpoint string `cfg:"otel.endpoint,format=httpsurl,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	// OTelTracesEndpoint and OTelLogsEndpoint are the signals' own URLs
	// (M7.1), such as https://collector.example.net:4318/v1/traces.
	OTelTracesEndpoint string `cfg:"otel.traces_endpoint,format=httpsurl,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelLogsEndpoint   string `cfg:"otel.logs_endpoint,format=httpsurl,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	// OTelSampler decides new local traces by OTelSampleRate, a share from
	// 0 to 1; a trace once sampled stays so in every process and attempt.
	OTelSampler    string    `cfg:"otel.sampler,enum=parentbased_traceidratio,default=parentbased_traceidratio,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelSampleRate string    `cfg:"otel.sample_rate,format=ratio,maxlen=16,default=0.01,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelBatch      OTelBatch `cfg:"otel.traces_batch,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	OTelTLS        OTelTLS   `cfg:"otel.tls,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`
	// OTelCredentials is a bearer token sent as Authorization, read again
	// at every export.
	OTelCredentials Secret `cfg:"otel.credentials,reload=restart,view=receive|cleanup|queue|deliver|tlsrpt|mcp|jmap"`

	// TLS holds the named TLS profiles; listeners reference them (M3.1:
	// server profiles of the receive role).
	TLS map[string]TLSProfile `cfg:"tls.profiles,reload=restart,view=receive|deliver|tlsrpt|queue|lookup|mcp|jmap"`
	// LDAP, MySQL and Redis are the directories of the lookup helper
	// (M10.5); no other role sees them.
	LDAP  map[string]LDAPProfile  `cfg:"ldap.profiles,reload=restart,view=lookup"`
	MySQL map[string]MySQLProfile `cfg:"mysql.profiles,reload=restart,view=lookup"`
	Redis map[string]RedisProfile `cfg:"redis.profiles,reload=restart,view=lookup"`

	// DNS holds the resolver profiles (M3.4 WP-2b); mx routes resolve
	// through the instance's dns.profile_ref.
	DNS map[string]DNSProfile `cfg:"dns.profiles,reload=restart,view=deliver|tlsrpt|receive"`

	// TLSRPT holds the reporting organizations (M3.4 WP-7a): deliver
	// hands its TLS findings as partial aggregates to the organization's
	// reporting service.
	TLSRPT map[string]TLSRPTOrganization `cfg:"tlsrpt.organizations,reload=restart,view=deliver|tlsrpt"`
	// TLSRPTService is the reporting service (switchpost-tlsrpt, M3.4
	// WP-7b): it accepts the organizations' batches, merges them per UTC
	// day and sends the reports.
	TLSRPTService TLSRPTService `cfg:"tlsrpt.service,reload=restart,view=tlsrpt"`
	// MCPService is the optional read-only MCP endpoint (switchpost-mcp, M19,
	// ARCHITECTURE "Read-only MCP endpoint").
	MCPService MCPService `cfg:"mcp.service,reload=restart,view=mcp"`
	// JMAPService is the optional JMAP submission server (switchpost-jmap, M20,
	// ARCHITECTURE "JMAP submission server").
	JMAPService JMAPService `cfg:"jmap.service,reload=restart,view=jmap"`
	// LookupHelper is the optional lookup program switchpost-lookup
	// (M4.4 WP-1, ARCHITECTURE "Confirmed roles" of lookups): a Socketmap
	// server whose maps run fixed queries with the key as data. Only this
	// program holds the directory's database access.
	LookupHelper LookupHelper `cfg:"lookup.helper,reload=restart,view=lookup"`
	// RateLimits are the egress budget profiles per source address and
	// recipient domain (M3.4 WP-8, ARCHITECTURE "Local delivery rates per
	// source IP and recipient domain"). Each egress counts locally.
	RateLimits map[string]RateProfile `cfg:"smtp.rate_limits,reload=restart,view=deliver"`
	// InboundRateLimits are the admission quota profiles (M3.4 WP-8b,
	// ARCHITECTURE "Sliding-window rate limits for inbound mail and
	// submission"). The queue store keeps their counters, shared by all
	// listeners and pods of an instance, and charges them with the
	// publication.
	InboundRateLimits map[string]InboundRateProfile `cfg:"smtpd.rate_limits,reload=restart,view=queue"`
	// DSNTemplates are the named texts of generated reports (M3.5 WP-5b,
	// ARCHITECTURE "Optional templates for failures and delays"); an
	// instance selects one with dsn.template_ref.
	DSNTemplates map[string]DSNTemplate `cfg:"dsn.templates,max=64,reload=next_attempt,view=queue"`

	// Nauthilus holds the authentication services of submission (M3.1).
	Nauthilus map[string]NauthilusProfile `cfg:"nauthilus.profiles,reload=restart,view=receive|jmap"`

	// Instances may be absent only next to a service that is no part of one.
	Instances map[string]Instance `cfg:"core.instances,nonempty,reload=restart,view=receive|cleanup|queue|deliver"`

	// AdminRoles grant local operators rights on the management socket
	// each instance's queue manager serves (M4.5 WP-2, ARCHITECTURE "CLI
	// and access"). Without a role the socket admits nobody.
	AdminRoles map[string]AdminRole `cfg:"admin.roles,max=32,reload=restart,view=queue|receive|cleanup|deliver"`

	// AdminRemote opts an instance's queue manager into remote
	// administration over mutual TLS (M4.5 WP-2d), keyed by instance:
	// operators are identified by their verified client certificate and
	// get the rights of the roles that name it, limited to the entry's
	// permissions.
	AdminRemote map[string]AdminRemote `cfg:"admin.remote,max=64,reload=restart,view=queue|receive|cleanup|deliver"`

	// Manifest ties the configuration to a signed description of it (M16.3).
	Manifest Manifest `cfg:"admin.manifest,reload=next_session,view=receive|cleanup|queue|deliver"`
}

// AdminRemote is one instance's remote management listener.
type AdminRemote struct {
	// Listen is host:port of the HTTPS listener.
	Listen string `cfg:"admin.listen,required,format=hostport,reload=restart"`
	// TLSProfile names a tls.profiles entry with a server certificate and
	// tls.client_auth: require_and_verify.
	TLSProfile Ref `cfg:"admin.tls_profile_ref,required,ref=tls_profiles,reload=restart"`
	// Permissions caps what a remote peer may do, whatever its roles
	// grant; empty means inspect only.
	Permissions []string `cfg:"admin.permissions,enum=inspect|queue_mutate|queue_cancel|simulate|activate,max=5,reload=restart"`
}

// AdminRole is a set of rights for local users on named instances.
type AdminRole struct {
	// Permissions are the granted rights: inspect reads queue state and
	// lists jobs, queue_mutate holds, releases, retries and moves recipients,
	// queue_cancel ends them (M16.2), simulate
	// plans the configuration candidate on disk and activate activates
	// it (M4.5 WP-2b).
	Permissions []string `cfg:"admin.permissions,required,nonempty,enum=inspect|queue_mutate|queue_cancel|simulate|activate,max=5,reload=restart"`
	// Users are local user names or numeric user IDs, resolved when the
	// queue manager starts; the socket identifies a peer by its user ID.
	Users []string `cfg:"admin.users,max=64,maxlen=32,reload=restart"`
	// Principals are client certificate names (subject common name or a
	// DNS name) of remote operators (M4.5 WP-2d). A role needs users,
	// principals or both.
	Principals []string `cfg:"admin.principals,max=64,maxlen=253,reload=restart"`
	// Instances limits the role to these instances; empty grants all.
	Instances []string `cfg:"admin.instances,max=64,maxlen=64,reload=restart"`
}

// OutboundTLS is a TLS policy smtp.policy_map_ref chooses by name (M12.2);
// the fields mean the same as on a route.
type OutboundTLS struct {
	TLSPolicy  string   `cfg:"smtp.tls_policy,required,enum=may|encrypt|verify|fingerprint|dane|dane_only,reload=next_attempt"`
	TLSProfile Ref      `cfg:"smtp.tls_profile_ref,ref=tls_profiles,reload=next_attempt"`
	SPKI       []string `cfg:"smtp.spki_sha256,max=8,maxlen=95,reload=next_attempt"`
}

// ConnectionReuse bounds the reuse of an outbound connection. IdleTimeout 0
// keeps it only for work that is ready at once.
type ConnectionReuse struct {
	Enabled         bool     `cfg:"smtp.enabled,default=false,reload=next_attempt"`
	MaxTransactions int64    `cfg:"smtp.max_transactions,min=1,max=10000,default=50,reload=next_attempt"`
	IdleTimeout     Duration `cfg:"smtp.idle_timeout,zero,max=5m,reload=next_attempt"`
}

// RouteProvenance chooses XCLIENT, which the next hop's access rules use,
// and XFORWARD, for its logs, and the attributes it may learn. Required
// defers a message whose next hop does not take them all.
type RouteProvenance struct {
	XClient    bool     `cfg:"smtp.xclient,default=false,reload=next_attempt"`
	XForward   bool     `cfg:"smtp.xforward,default=false,reload=next_attempt"`
	Attributes []string `cfg:"smtp.attributes,enum=NAME|ADDR|PORT|PROTO|HELO|IDENT|SOURCE,max=7,reload=next_attempt"`
	Required   bool     `cfg:"smtp.required,default=false,reload=next_attempt"`
}

// SMTPTimeouts bound the steps of outbound sessions (M11.2, RFC 5321
// §4.5.3.2). Attempt bounds a whole attempt up to the terminator; 0 leaves
// it to the lease.
type SMTPTimeouts struct {
	Connect      Duration `cfg:"smtp.connect,min=1s,max=10m,default=30s,reload=next_attempt"`
	Greeting     Duration `cfg:"smtp.greeting,min=1s,max=30m,default=5m,reload=next_attempt"`
	EHLO         Duration `cfg:"smtp.ehlo,min=1s,max=30m,default=5m,reload=next_attempt"`
	TLSHandshake Duration `cfg:"smtp.tls_handshake,min=1s,max=30m,default=5m,reload=next_attempt"`
	Auth         Duration `cfg:"smtp.auth,min=1s,max=30m,default=5m,reload=next_attempt"`
	Mail         Duration `cfg:"smtp.mail,min=1s,max=30m,default=5m,reload=next_attempt"`
	Rcpt         Duration `cfg:"smtp.rcpt,min=1s,max=30m,default=5m,reload=next_attempt"`
	DataStart    Duration `cfg:"smtp.data_start,min=1s,max=30m,default=2m,reload=next_attempt"`
	DataBlock    Duration `cfg:"smtp.data_block,min=1s,max=30m,default=3m,reload=next_attempt"`
	DataFinal    Duration `cfg:"smtp.data_final,min=1m,max=30m,default=10m,reload=next_attempt"`
	LMTPFinal    Duration `cfg:"smtp.lmtp_final,min=1m,max=30m,default=10m,reload=next_attempt"`
	Reset        Duration `cfg:"smtp.reset,min=1s,max=30m,default=30s,reload=next_attempt"`
	Quit         Duration `cfg:"smtp.quit,min=1s,max=1m,default=10s,reload=next_attempt"`
	Attempt      Duration `cfg:"smtp.attempt,max=2h,reload=next_attempt"`
}

// Route is one transport and one logical next hop.
type Route struct {
	// Transport srsmail (M6.1) hands each relayed redirect to the srsmail
	// forwarding service, whose private API is the Unix socket NextHop.
	// Transport discard (M5.3, Postfix discard) reports each recipient
	// delivered without a connection; it has no next hop.
	Transport string `cfg:"routing.transport,required,enum=smtp|lmtp|srsmail|discard|grpc,reload=next_attempt,view=receive|queue|deliver"`
	// NextHop is a fixed host:port, a Unix socket, or mx: the recipient
	// domain's mail exchangers on port 25 (M3.4 WP-2b).
	// Receive sees it for an srsmail route's egress identity, the
	// provider that validates return addresses (M6.1).
	// Required except with transport discard (validateRouteNextHop).
	NextHop string `cfg:"smtp.next_hop,format=nexthop,reload=next_attempt,view=receive|queue|deliver"`
	// AllowedNetworks (M12.1) are the only networks the fixed TCP next hop
	// may be reached in, whatever its name resolves to.
	AllowedNetworks []string `cfg:"routing.allowed_networks,format=cidr,max=32,reload=next_attempt"`
	FinalDelivery   bool     `cfg:"smtp.final_delivery,default=false,reload=next_attempt"`
	// TemporaryReplies (M5) are regular expressions (RE2) over
	// "phase code text" of a permanent reply of the next hop, the text
	// as received with its enhanced code, such as
	// "final 554 5.5.0 Protocol error"; a match is retried as temporary,
	// like Postfix smtp_delivery_status_filter.
	TemporaryReplies []string `cfg:"smtp.temporary_replies,max=32,maxlen=512,reload=next_attempt"`
	// MaxRecipients caps the recipients of one transaction on the route
	// (M5, Postfix transport_destination_recipient_limit); 0 sets no
	// cap. The queue leases at most that many, so a change needs a
	// restart of the queue.
	MaxRecipients int64 `cfg:"smtp.max_recipients,min=0,max=100000,default=0,reload=next_attempt"`
	// MaxConcurrency caps the route's concurrent deliveries (M5, Postfix
	// transport_destination_concurrency_limit); 0 takes
	// queue.max_per_next_hop. The queue enforces it, so a change needs a
	// restart of the queue.
	MaxConcurrency int64 `cfg:"smtp.max_concurrency,min=0,max=100000,default=0,reload=next_attempt"`
	// MinTransactionInterval spaces the starts of deliveries on the route
	// over every worker of the queue (M11.2, Postfix
	// transport_destination_rate_delay); the queue enforces it.
	MinTransactionInterval Duration `cfg:"smtp.min_transaction_interval,max=1h,reload=next_attempt"`
	// Chunking sends the content with BDAT where the next hop offers
	// CHUNKING (RFC 3030, M11.1), otherwise with DATA.
	Chunking bool `cfg:"smtp.chunking,default=false,reload=next_attempt"`
	// ConnectionReuse lets one connection carry several transactions
	// (M11.2, ARCHITECTURE "Reusing outbound SMTP connections").
	ConnectionReuse ConnectionReuse `cfg:"smtp.connection_reuse,reload=next_attempt"`
	// Provenance tells a fixed next hop where a message came from (M11.3).
	Provenance RouteProvenance `cfg:"smtp.provenance,reload=next_attempt"`
	// DeliveryHeaders are the fields deliver adds to the outbound copy
	// (M4.1 WP-1, ARCHITECTURE "Final delivery and delivery headers per
	// route").
	DeliveryHeaders DeliveryHeaders `cfg:"smtp.delivery_headers,reload=next_attempt"`
	// TLSPolicy governs STARTTLS to a TCP next hop (M3.4 WP-2a): none
	// sends in cleartext, may uses TLS when offered without verifying,
	// encrypt requires TLS, verify requires TLS and the next hop's name
	// in a certificate the profile's CA (or the system roots) issued.
	// Empty is may for a TCP next hop and none for a Unix socket. On an
	// mx route DANE applies under every policy, none included (M3.4
	// WP-3); dane names that, and dane_only delivers only to exchangers
	// that usable TLSA records authenticate.
	TLSPolicy  string `cfg:"smtp.tls_policy,enum=none|may|encrypt|verify|fingerprint|dane|dane_only,reload=next_attempt"`
	TLSProfile Ref    `cfg:"smtp.tls_profile_ref,ref=tls_profiles,reload=next_attempt"`
	// SPKI are the pins of tls_policy fingerprint (M12.2): SHA-256 of the
	// DER SubjectPublicKeyInfo of the next hop's leaf certificate in hex.
	SPKI []string `cfg:"smtp.spki_sha256,max=8,maxlen=95,reload=next_attempt"`
	// PolicyMap names a lookup.maps entry of the using instance that maps
	// the next hop, or on an mx route the recipient domain, to one of the
	// instance's smtp.tls_profiles (M12.2).
	PolicyMap string `cfg:"smtp.policy_map_ref,maxlen=64,reload=next_attempt"`
	// EHLOName, BindIPv4 and BindIPv6 override the instance's values one
	// by one (M3.4 WP-6); an absent field inherits. A binding is auto
	// (the operating system picks the source), disabled, or a local
	// address of its family. Their reload class is the target state:
	// deliver reads routes at start until it gains generations.
	EHLOName string `cfg:"smtp.ehlo_name,format=hostname,reload=next_attempt"`
	BindIPv4 string `cfg:"smtp.bind_ipv4,maxlen=64,reload=next_attempt"`
	BindIPv6 string `cfg:"smtp.bind_ipv6,maxlen=64,reload=next_attempt"`
	// DestinationLimitMap names a lookup.maps entry of the using
	// instance whose hit names a smtp.rate_limits profile for the
	// recipient domain; a miss takes DefaultDestinationLimit (M3.4 WP-8).
	DestinationLimitMap     string `cfg:"smtp.destination_limit_map_ref,maxlen=64,reload=next_attempt"`
	DefaultDestinationLimit Ref    `cfg:"smtp.default_destination_limit_ref,ref=rate_limits,reload=next_attempt"`
	// Auth is the service login to a fixed relay host (M4.4 WP-3b,
	// ARCHITECTURE "Outbound SMTP AUTH for a fixed relay host"). The
	// password is read when deliver activates the generation.
	Auth RouteAuth `cfg:"smtp.auth,reload=next_attempt"`
	// SRSMail is the forwarding service of a route with
	// routing.transport: srsmail (M6.1, ARCHITECTURE "Forwarding without
	// shared queue access").
	SRSMail SRSMailRoute `cfg:"forwarding.srsmail,reload=next_attempt"`
	// The grpc.* fields are the relay host of a route with
	// routing.transport: grpc (M8.1, ARCHITECTURE "Relay hosts for gRPC and
	// SMTP"): its endpoint and the instance behind it. The TLS profile's CA
	// or the system roots verify its certificate for the endpoint's name.
	GRPCEndpoint    string        `cfg:"grpc.endpoint,format=hostport,reload=next_attempt,view=queue|deliver"`
	GRPCDestination string        `cfg:"grpc.destination_instance,maxlen=128,reload=next_attempt,view=queue|deliver"`
	GRPCTLSProfile  Ref           `cfg:"grpc.tls_profile_ref,ref=tls_profiles,reload=next_attempt,view=deliver"`
	GRPCAuth        GRPCAuth      `cfg:"grpc.auth,reload=next_attempt,view=deliver"`
	GRPCTimeout     Duration      `cfg:"grpc.rpc_timeout,min=1s,max=1h,default=30s,reload=next_attempt,view=deliver"`
	GRPCIdle        Duration      `cfg:"grpc.idle_timeout,min=1s,max=24h,default=15m,reload=next_attempt,view=deliver"`
	GRPCKeepalive   GRPCKeepalive `cfg:"grpc.keepalive,reload=next_attempt,view=deliver"`
	// GRPCWindow and GRPCMaxCalls bound the RPCs a deliver process starts to
	// the host in any sliding window, every attempt included.
	GRPCWindow   Duration `cfg:"grpc.window,min=1s,max=1h,default=1m,reload=next_attempt,view=deliver"`
	GRPCMaxCalls int64    `cfg:"grpc.max_rpc_attempts,min=1,max=1000000,default=300,reload=next_attempt,view=deliver"`
}

// GRPCAuth is the service login of a grpc route: exactly one method.
type GRPCAuth struct {
	Method    string `cfg:"grpc.method,enum=shared_secret|mtls|oauth2,reload=next_attempt"`
	ServiceID string `cfg:"grpc.service_id,maxlen=64,reload=next_attempt"`
	Secret    Secret `cfg:"grpc.secret,reload=next_attempt"`
	// TLSProfile holds the client certificate (mtls).
	TLSProfile Ref `cfg:"grpc.tls_profile_ref,ref=tls_profiles,reload=next_attempt"`
	// The client credentials grant (oauth2, RFC 6749 §4.4); the endpoint is
	// verified with TokenTLSProfile or the system roots.
	TokenURL        string   `cfg:"grpc.token_url,format=httpsurl,maxlen=4096,reload=next_attempt"`
	TokenTLSProfile Ref      `cfg:"grpc.token_tls_profile_ref,ref=tls_profiles,reload=next_attempt"`
	ClientID        string   `cfg:"grpc.client_id,maxlen=256,reload=next_attempt"`
	ClientSecret    Secret   `cfg:"grpc.client_secret,reload=next_attempt"`
	Scopes          []string `cfg:"grpc.scopes,max=16,maxlen=128,reload=next_attempt"`
}

// GRPCKeepalive sends HTTP/2 PINGs on a quiet channel; both sides must
// allow them. An absent interval sends none.
type GRPCKeepalive struct {
	Interval Duration `cfg:"grpc.interval,min=10s,max=24h,reload=next_attempt"`
	Timeout  Duration `cfg:"grpc.timeout,min=1s,max=5m,default=20s,reload=next_attempt"`
	Idle     bool     `cfg:"grpc.permit_without_stream,default=false,reload=next_attempt"`
}

// GRPCRelay is the receiving side of an instance (grpc.relay, M8.1).
type GRPCRelay struct {
	Listen     string                 `cfg:"grpc.listen,format=hostport,reload=restart,view=receive|deliver"`
	TLSProfile Ref                    `cfg:"grpc.tls_profile_ref,ref=tls_profiles,reload=restart"`
	Methods    []string               `cfg:"grpc.allowed_methods,enum=shared_secret|mtls|oauth2,max=3,reload=next_session"`
	Services   map[string]GRPCService `cfg:"grpc.services,max=256,reload=next_session"`
}

// JMAPSubmit is an instance's native submission service (jmap.submit, M17.1): a
// JMAP service hands over the messages of its users under job IDs it may
// repeat.
type JMAPSubmit struct {
	Enabled    bool   `cfg:"jmap.enabled,default=false,reload=restart"`
	Listen     string `cfg:"jmap.listen,format=hostport,reload=restart"`
	TLSProfile Ref    `cfg:"jmap.tls_profile_ref,ref=tls_profiles,reload=next_session"`
	// ServiceID names the service in jobs and logs; AuthorizedSAN is the DNS
	// name of the client certificate it must present.
	ServiceID     string `cfg:"jmap.service_id,maxlen=64,reload=next_session"`
	AuthorizedSAN string `cfg:"jmap.authorized_san,format=hostname,reload=next_session"`
	// AccountDomains are the domains of the users the service may submit for.
	AccountDomains []string `cfg:"jmap.account_domains,format=hostname,max=1000,reload=next_session"`
	// Further are other services beside ServiceID, by name.
	Further map[string]JMAPProducer `cfg:"jmap.further_services,max=16,reload=next_session"`
	// ReplayWindow is how long a job stays known after its end. It is never
	// shorter than the time a job may first be taken (queue.SubmissionClaim).
	ReplayWindow Duration `cfg:"jmap.replay_window,min=168h,max=744h,default=168h,reload=next_session"`
	// Timeout bounds the wait for each part of a message.
	Timeout   Duration `cfg:"jmap.timeout,min=1s,max=10m,default=10s,reload=next_session"`
	MaxActive int64    `cfg:"jmap.max_active,min=1,max=1000,default=20,reload=restart"`
}

// JMAPProducer is one service that may submit: the DNS name of its client
// certificate and the domains of the users it may name.
type JMAPProducer struct {
	AuthorizedSAN  string   `cfg:"jmap.authorized_san,required,format=hostname,reload=next_session"`
	AccountDomains []string `cfg:"jmap.account_domains,required,nonempty,format=hostname,max=1000,reload=next_session"`
}

// Producers returns all services that may submit, by name.
func (j JMAPSubmit) Producers() map[string]JMAPProducer {
	all := map[string]JMAPProducer{j.ServiceID: {AuthorizedSAN: j.AuthorizedSAN, AccountDomains: j.AccountDomains}}
	maps.Copy(all, j.Further)

	return all
}

// GRPCService is one source service: how it logs in, what it may do, whose
// jobs it hands over and which recipient domains it may address.
type GRPCService struct {
	Methods     []string `cfg:"grpc.allowed_methods,required,nonempty,enum=shared_secret|mtls|oauth2,max=3,reload=next_session"`
	Permissions []string `cfg:"grpc.permissions,required,nonempty,enum=submit|health,max=2,reload=next_session"`
	// Secret is the current key, PreviousSecret the one a rotation still
	// admits before PreviousUntil, an absolute UTC time.
	Secret         Secret   `cfg:"grpc.secret,reload=next_session"`
	PreviousSecret Secret   `cfg:"grpc.previous_secret,reload=next_session"`
	PreviousUntil  string   `cfg:"grpc.previous_secret_valid_until,maxlen=32,reload=next_session"`
	DNSSANs        []string `cfg:"grpc.dns_sans,format=hostname,max=16,reload=next_session"`
	IPSANs         []string `cfg:"grpc.ip_sans,format=ip,max=16,reload=next_session"`
	// Issuer, Audience, Subject and Scope bind the service's access tokens
	// (RFC 9068); IssuerTLSProfile verifies the issuer.
	Issuer           string   `cfg:"grpc.issuer,format=httpsurl,maxlen=4096,reload=next_session"`
	IssuerTLSProfile Ref      `cfg:"grpc.issuer_tls_profile_ref,ref=tls_profiles,reload=next_session"`
	Audience         string   `cfg:"grpc.audience,maxlen=256,reload=next_session"`
	Subject          string   `cfg:"grpc.subject,maxlen=256,reload=next_session"`
	Scope            string   `cfg:"grpc.scope,maxlen=128,reload=next_session"`
	SourceInstances  []string `cfg:"grpc.source_instances,maxlen=128,max=64,reload=next_session"`
	RecipientDomains []string `cfg:"grpc.recipient_domains,format=hostname,max=1000,reload=next_session"`
	// SMTPAccounts are the authenticated accounts under which the same
	// service submits over SMTP, so both paths share its quota.
	SMTPAccounts []string `cfg:"grpc.smtp_accounts,maxlen=255,max=16,reload=restart"`
}

// GRPCKeepalivePolicy is what the relay listener allows its clients.
type GRPCKeepalivePolicy struct {
	MinInterval Duration `cfg:"grpc.min_interval,min=10s,max=24h,default=5m,reload=restart"`
	Idle        bool     `cfg:"grpc.permit_without_stream,default=false,reload=restart"`
}

// PerService bounds what each service hands over within a sliding window,
// over SMTP and gRPC together.
type PerService struct {
	Window        Duration `cfg:"routing.window,min=1s,max=744h,default=1m,reload=restart"`
	MaxMessages   int64    `cfg:"routing.max_messages,min=1,max=100000000,reload=restart"`
	MaxRecipients int64    `cfg:"routing.max_recipients,min=1,max=1000000000,reload=restart"`
	MaxBytes      int64    `cfg:"routing.max_bytes,min=1,max=1125899906842624,reload=restart"`
}

// SRSMailRoute configures the srsmail forwarding service of a route. A
// redirect a mailbox server executed arrives on a dedicated input with
// the original envelope sender and the redirecting hosted address in the
// first field after the trace fields, MarkerField; deliver registers
// each target as its own srsmail context, which applies SRS and DKIM2
// and hands the copy to egress.
type SRSMailRoute struct {
	// Mode redirect forwards relayed redirects; return hands bounces to
	// srsmail's return addresses back through srsmail (MX).
	Mode string `cfg:"forwarding.mode,enum=redirect|return,default=redirect,reload=next_attempt,view=receive|queue|deliver"`
	// Token is the bearer token of the srsmail producer principal (the
	// return principal in mode return); it is read when deliver
	// activates the generation.
	Token Secret `cfg:"forwarding.token,reload=next_attempt"`
	// Instance, Route and SigningDomain are the principal's instance,
	// the srsmail egress route and the signing domain of the copies.
	Instance      string `cfg:"forwarding.instance,maxlen=64,reload=next_attempt,view=receive|queue|deliver"`
	Route         string `cfg:"forwarding.route,maxlen=64,reload=next_attempt"`
	SigningDomain string `cfg:"forwarding.signing_domain,format=hostname,reload=next_attempt"`
	// RequireTLS asks srsmail's egress route to enforce TLS; a message
	// with REQUIRETLS asks it too.
	RequireTLS bool `cfg:"forwarding.require_tls,reload=next_attempt"`
	// MarkerField names the field the mailbox server prepends to a
	// redirect (ShardPost: X-Sieve-Redirected-From); receive records it
	// with a redirect input's message.
	MarkerField string `cfg:"forwarding.marker_field,nonempty,maxlen=64,default=X-Sieve-Redirected-From,reload=next_attempt,view=receive|queue|deliver"`
	// UnmarkedRoute takes a message without the marker on the first
	// attempt, such as a vacation or notify reply of the same mailbox
	// server; without it such a message fails.
	UnmarkedRoute Ref `cfg:"forwarding.unmarked_route_ref,ref=routing.routes,reload=next_attempt"`
	// Timeout bounds one call to the API.
	Timeout Duration `cfg:"forwarding.timeout,min=1s,max=10m,default=2m,reload=next_attempt"`
	// MaxMessageBytes is the largest message deliver hands over: the
	// request carries it twice in base64. WorkingSetBytes bounds what
	// the route's attempts hold for requests at once.
	// ClassicLocalRoute is srsmail's route for a return to a target in
	// LocalDomains when neither message carries DKIM2 fields (mode
	// return); without it every return takes Route.
	ClassicLocalRoute string   `cfg:"forwarding.classic_local_route,maxlen=64,reload=next_attempt"`
	LocalDomains      []string `cfg:"forwarding.local_domains,format=hostname,max=1024,reload=next_attempt"`
	MaxMessageBytes   int64    `cfg:"forwarding.max_message_bytes,min=1024,max=268435456,default=52428800,reload=next_attempt"`
	WorkingSetBytes   int64    `cfg:"forwarding.working_set_bytes,min=1048576,max=68719476736,default=1073741824,reload=next_attempt"`
	// present records the key itself, so a block of defaulted values
	// alone is still refused on another transport.
	present bool `cfg:"-"`
}

// Set reports whether the block is configured, also one of defaulted
// values only.
func (s SRSMailRoute) Set() bool {
	return s.present || s.Token.IsSet() || s.Instance != "" || s.Route != "" || s.SigningDomain != "" || s.UnmarkedRoute != "" ||
		s.ClassicLocalRoute != "" || len(s.LocalDomains) > 0
}

func (s *SRSMailRoute) markPresent() { s.present = true }

// RouteAuth is the service account of a fixed relay host.
type RouteAuth struct {
	Mechanism string `cfg:"smtp.mechanism,enum=plain,reload=next_attempt"`
	Username  string `cfg:"smtp.username,maxlen=256,reload=next_attempt"`
	Password  Secret `cfg:"smtp.password,reload=next_attempt"`
	// present records the key itself, so an empty block is refused
	// rather than read as no login.
	present bool `cfg:"-"`
}

// Set reports whether the block is configured, also an empty one.
func (a RouteAuth) Set() bool {
	return a.present || a.Mechanism != "" || a.Username != "" || a.Password.IsSet()
}

func (a *RouteAuth) markPresent() { a.present = true }

// DeliveryHeaders correspond to the flags D, O and R of Postfix
// smtp/lmtp(8). DeliveredTo and XOriginalTo give every recipient a copy
// of its own.
type DeliveryHeaders struct {
	DeliveredTo bool `cfg:"smtp.delivered_to,default=false,reload=next_attempt"`
	// XOriginalTo is in receive's view too: receive keeps two received
	// addresses of one mailbox apart on such a route (M4.1 WP-3).
	XOriginalTo bool `cfg:"smtp.x_original_to,default=false,reload=next_attempt,view=receive|queue|deliver"`
	ReturnPath  bool `cfg:"smtp.return_path,default=false,reload=next_attempt"`
	// Remove names header fields the outbound copy leaves without, such
	// as fields a filter added for internal use (M5); the queued message
	// keeps them. Fields a signature or the trace needs are refused.
	Remove []string `cfg:"smtp.remove,maxlen=76,max=64,reload=next_attempt"`
}

// PerRecipient reports whether every recipient needs a copy of its own.
func (h DeliveryHeaders) PerRecipient() bool { return h.DeliveredTo || h.XOriginalTo }

// InboundRateProfile is an admission quota per key value: the
// authenticated account or the verified client address.
type InboundRateProfile struct {
	Key     string              `cfg:"smtpd.key,required,enum=authenticated_account|client_ip,reload=restart"`
	Windows []InboundRateWindow `cfg:"smtpd.windows,required,nonempty,max=8,reload=restart"`
}

// InboundRateWindow bounds what accepted messages contribute within a
// sliding Window; a zero limit is not checked, but one must be set.
type InboundRateWindow struct {
	Window             Duration `cfg:"smtpd.window,required,min=1s,max=744h,reload=restart"`
	MaxMessages        int64    `cfg:"smtpd.max_messages,min=1,max=100000000,reload=restart"`
	MaxAcceptedRcpts   int64    `cfg:"smtpd.max_accepted_recipients,min=1,max=1000000000,reload=restart"`
	MaxFinalRecipients int64    `cfg:"smtpd.max_final_recipients,min=1,max=1000000000,reload=restart"`
}

// RateProfile is an egress budget: every window must have room.
type RateProfile struct {
	Windows []RateWindow `cfg:"smtp.windows,required,nonempty,max=8,reload=restart"`
}

// RateWindow allows MaxRecipientAttempts RCPT commands sent in any
// sliding Window.
type RateWindow struct {
	Window               Duration `cfg:"smtp.window,required,min=1s,max=24h,reload=restart"`
	MaxRecipientAttempts int64    `cfg:"smtp.max_recipient_attempts,required,min=1,max=100000000,reload=restart"`
}

// Instance owns its listeners, queue, namespace and policy context.
type Instance struct {
	// LuaDigests are the SHA-256 digests of the Lua sources as the compiler found
	// them, by lua.file: what a generation is judged and signed with is what it
	// runs, also when a rollback builds it again.
	LuaDigests map[string]string `cfg:"-"`
	// UsesRoutes are the routes the whole configuration can send this instance's
	// mail on (RoutesUsed), computed when a role's view is made; nil in an instance
	// made by hand, which may use every route.
	UsesRoutes map[string]bool `cfg:"-"`

	Hostname   string `cfg:"core.hostname,required,format=hostname,reload=restart"`
	Postmaster string `cfg:"core.postmaster,format=address,maxlen=320,reload=next_session,view=receive|queue"`

	// ConditionSets replace the global sets of the same type and name.
	ConditionSets ConditionSets `cfg:"core.condition_sets,reload=next_session,view=receive"`

	// SoftBounce answers local permanent policy refusals temporarily and
	// retries permanent delivery failures within the lifetime and the
	// attempt cap (M3.5 WP-6b, ARCHITECTURE "SMTP reject footers and
	// soft bounce").
	SoftBounce bool `cfg:"core.soft_bounce,default=false,reload=next_transaction,view=receive|queue"`

	// DoubleBounceRecipient receives the administrative alert for a
	// generated report that failed; empty uses core.postmaster (M3.5
	// WP-4, ARCHITECTURE "Administrative double-bounce alert").
	DoubleBounceRecipient string `cfg:"dsn.double_bounce_recipient,format=address,maxlen=320,reload=next_attempt,view=queue"`

	// DelayNotice is the delay notice (M3.5 WP-3b, ARCHITECTURE "Delay
	// notices, success reports and undeliverable bounces").
	DelayNotice DelayNotice `cfg:"dsn.delay_notice,reload=next_attempt,view=queue"`

	// FailureReport selects what a generated failure report returns of
	// the original (M3.5 WP-5a, ARCHITECTURE "Returning the original
	// message in locally generated failure reports").
	FailureReport FailureReport `cfg:"dsn.failure_report,reload=next_attempt,view=queue"`

	// TemplateRef selects a dsn.templates entry; empty keeps the built-in
	// English texts (M3.5 WP-5b).
	TemplateRef Ref `cfg:"dsn.template_ref,ref=dsn_templates,reload=next_attempt,view=queue"`

	MaxConnections int64 `cfg:"smtpd.max_connections,min=1,max=1000000,default=100,reload=next_session,view=receive"`
	// MaxHandshakes bounds the TLS handshakes running at once: one more
	// gets 454 4.7.0 on STARTTLS and a closed connection on implicit TLS
	// (M10.3).
	MaxHandshakes int64 `cfg:"smtpd.max_tls_handshakes,min=1,max=1000000,default=1000,reload=next_session,view=receive"`
	// PostmasterTarget takes the mail of Postmaster (RFC 5321 §4.5.1)
	// where no mailbox of that name answers; empty uses core.postmaster.
	PostmasterTarget string `cfg:"smtpd.postmaster_target,format=address,maxlen=320,reload=next_transaction,view=receive"`
	// Extensions is the most the listeners offer at EHLO; empty is
	// everything this build serves but CHUNKING (M11.1), which is offered
	// only where it is listed.
	Extensions []string            `cfg:"smtpd.extensions,enum=SIZE|8BITMIME|PIPELINING|ENHANCEDSTATUSCODES|SMTPUTF8|DSN|STARTTLS|REQUIRETLS|LIMITS|AUTH|CHUNKING,later=BINARYMIME,max=16,reload=next_session,view=receive"`
	Listeners  map[string]Listener `cfg:"smtpd.listeners,reload=next_session,view=receive"`
	Limits     SessionLimits       `cfg:"smtpd.limits,reload=next_session,view=receive"`
	// Admission bounds what one client may try across its sessions and
	// the instance's listeners (M4.5f, ARCHITECTURE "SMTP framing and
	// admission safeguards", "Work before acceptance").
	Admission Admission       `cfg:"smtpd.admission,reload=next_session,view=receive"`
	Timeouts  SessionTimeouts `cfg:"smtpd.timeouts,reload=next_session,view=receive"`
	// InboundDomains are the domains served; an instance that only relays has none.
	InboundDomains []InboundDomain `cfg:"smtpd.inbound_domains,reload=next_transaction,view=receive|cleanup|queue"`
	RelayDefault   string          `cfg:"smtpd.relay_default,enum=reject|permit,default=reject,reload=next_transaction,view=receive"`
	// RelayRules decide each recipient before it is accepted; the first
	// matching rule applies, else RelayDefault. Without rules an instance
	// permits its served domains on every listener (M1 behavior).
	RelayRules []RelayRule `cfg:"smtpd.relay_rules,max=256,reload=next_transaction,view=receive"`
	// MailFromRules decide MAIL FROM in order; MailFromDefault applies at
	// the end of the list.
	MailFromDefault string         `cfg:"smtpd.mail_from_default,enum=permit|reject,default=permit,reload=next_transaction,view=receive"`
	MailFromRules   []MailFromRule `cfg:"smtpd.mail_from_rules,max=256,reload=next_transaction,view=receive"`
	// RcptRules decide each recipient after the relay check and the
	// recipient directory, which no rule can skip; RcptDefault applies
	// when the list ends without a terminal result.
	RcptDefault string `cfg:"smtpd.rcpt_default,enum=permit|reject,default=permit,reload=next_transaction,view=receive"`
	// RejectPolicy chooses temporary or permanent rejection for the
	// configurable reasons of the status catalog; UnknownRecipientReply
	// how much an unknown-recipient reply discloses (M3.5 WP-6c,
	// ARCHITECTURE "Rejection policy by reason").
	RejectPolicy          []RejectPolicy `cfg:"smtpd.reject_policy,max=16,reload=next_transaction,view=receive"`
	UnknownRecipientReply string         `cfg:"smtpd.unknown_recipient_reply,enum=generic|reason|address,default=generic,reload=next_transaction,view=receive"`
	// RejectFooters append one footer to an eligible local refusal,
	// selected by its catalog key (M3.5 WP-6c2, ARCHITECTURE "SMTP
	// reject footers and soft bounce").
	RejectFooters []RejectFooter `cfg:"smtpd.reject_footers,max=32,reload=next_transaction,view=receive"`
	RcptRules     []RcptRule     `cfg:"smtpd.rcpt_rules,max=256,reload=next_transaction,view=receive"`
	// RestrictionClasses (M5.3) name single access actions, like Postfix
	// smtpd_restriction_classes reduced to one action each: an access map
	// value that is exactly a class name acts as the class's action, so a
	// map that answers a Postfix class name keeps working.
	RestrictionClasses map[string]string `cfg:"smtpd.restriction_classes,maxlen=320,max=32,reload=next_transaction,view=receive"`
	// Stage lists (ARCHITECTURE "Rule evaluation per stage"): static
	// rules in list order, the first terminal result wins, the default
	// applies when no rule decides. Connect is decided per session from
	// the session's generation, EHLO too.
	ConnectDefault      string      `cfg:"smtpd.connect_default,enum=permit|reject,default=permit,reload=next_session,view=receive"`
	ConnectRules        []StageRule `cfg:"smtpd.connect_rules,max=256,reload=next_session,view=receive"`
	HeloDefault         string      `cfg:"smtpd.helo_default,enum=permit|reject,default=permit,reload=next_session,view=receive"`
	HeloRules           []StageRule `cfg:"smtpd.helo_rules,max=256,reload=next_session,view=receive"`
	BeforeDataDefault   string      `cfg:"smtpd.before_data_default,enum=permit|reject,default=permit,reload=next_transaction,view=receive"`
	BeforeDataRules     []StageRule `cfg:"smtpd.before_data_rules,max=256,reload=next_transaction,view=receive"`
	EndOfMessageDefault string      `cfg:"smtpd.end_of_message_default,enum=permit|reject,default=permit,reload=next_transaction,view=receive"`
	EndOfMessageRules   []StageRule `cfg:"smtpd.end_of_message_rules,max=256,reload=next_transaction,view=receive"`
	// EndOfHeadersRules run once the header section is complete
	// (ARCHITECTURE "Confirmed visible sender check"); only
	// header_sender_login is implemented, and permit is the only default.
	EndOfHeadersDefault string       `cfg:"smtpd.end_of_headers_default,enum=permit|reject,default=permit,reload=next_transaction,view=receive"`
	EndOfHeadersRules   []HeaderRule `cfg:"smtpd.end_of_headers_rules,max=256,reload=next_transaction,view=receive"`
	// Maps are the instance's lookup maps: static entries or a named
	// data set of a connection.
	Maps        map[string]LookupMap        `cfg:"lookup.maps,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	Connections map[string]LookupConnection `cfg:"lookup.connections,reload=next_transaction,view=receive|deliver"`
	// PolicyServices are Postfix SMTP access policy delegation servers
	// that stage lists name with smtpd.policy_service_ref.
	PolicyServices map[string]PolicyService `cfg:"policy.services,reload=next_transaction,view=receive"`
	// NauthilusPolicies are Nauthilus Generic Policy API targets that
	// rules name with smtpd.nauthilus_ref (M3.3 WP-3).
	NauthilusPolicies map[string]NauthilusPolicy `cfg:"nauthilus.policies,reload=next_transaction,view=receive"`
	// MilterFilters are Sendmail Milter protocol 6 filters that rules
	// name with smtpd.milter_ref (M3.3 WP-4).
	MilterFilters map[string]MilterFilter `cfg:"milter.filters,reload=next_transaction,view=receive"`
	// HookRegistrations are MTA Hooks registrations (draft-03) that
	// rules name with smtpd.mta_hook_ref (M3.3 WP-5).
	HookRegistrations map[string]HookRegistration `cfg:"hooks.registrations,reload=next_transaction,view=receive|deliver"`
	// Lua policy scripts (ARCHITECTURE "SwitchPost Lua policy API v1"):
	// the administrator-controlled script root, the worker processes,
	// the invocation budget and the named bindings. Rule lists name a
	// binding with smtpd.lua_ref; lua.calls holds call sites without a
	// list.
	// Cleanup reads them too and, like every role but receive, takes
	// them at start.
	LuaRoot     string                `cfg:"lua.root,format=abspath,maxlen=4096,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	LuaPlatform LuaPlatform           `cfg:"lua.platform,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	LuaWorker   LuaWorker             `cfg:"lua.worker,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	LuaBudget   LuaBudget             `cfg:"lua.budget,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	LuaBindings map[string]LuaBinding `cfg:"lua.bindings,max=256,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	LuaCalls    []LuaCall             `cfg:"lua.calls,max=256,reload=next_transaction,view=receive|cleanup|queue|deliver"`
	// HoldSources and DiscardSources are the filters whose quarantine holds
	// a message at its acceptance and whose DISCARD drops it (M13.1).
	// FindingSources are the filters whose authentication results count, and
	// AuthservID the name they report under; empty is dkim2.authserv_id or
	// core.hostname (M17.4).
	FindingSources []FindingSource `cfg:"smtpd.finding_sources,max=16,reload=next_transaction,view=receive"`
	AuthservID     string          `cfg:"smtpd.authserv_id,maxlen=255,reload=next_transaction,view=receive"`
	HoldSources    []FilterSource  `cfg:"smtpd.hold_sources,max=64,reload=next_transaction,view=receive"`
	DiscardSources []FilterSource  `cfg:"smtpd.discard_sources,max=64,reload=next_transaction,view=receive"`
	// LookupParallel bounds concurrent external lookups of the instance;
	// LookupWaiting more wait at most LookupWait for a slot.
	LookupParallel int64    `cfg:"lookup.max_parallel,min=1,max=10000,default=64,reload=next_transaction,view=receive|deliver"`
	LookupWaiting  int64    `cfg:"lookup.max_waiting,min=0,max=10000,default=32,reload=next_transaction,view=receive|deliver"`
	LookupWait     Duration `cfg:"lookup.wait_timeout,min=1ms,max=10s,default=200ms,reload=next_transaction,view=receive|deliver"`
	// AliasMap names the lookup.maps entry that expands addresses at
	// served domains into direct targets (docs/addresses-and-provenance.md).
	AliasMap    string      `cfg:"lookup.alias_map_ref,maxlen=255,reload=next_transaction,view=receive"`
	AliasLimits AliasLimits `cfg:"lookup.alias_limits,reload=next_transaction,view=receive"`
	// AliasForwardDomains are the external domains an alias may forward
	// to (proposal); an external target elsewhere is a broken mapping.
	AliasForwardDomains []string `cfg:"lookup.alias_forward_domains,format=hostname,max=1024,reload=next_transaction,view=receive"`
	// AliasForwardAny (M5.3) lets an alias forward to any external
	// domain through the relay host, like a Postfix virtual alias.
	AliasForwardAny bool `cfg:"lookup.alias_forward_any,default=false,reload=next_transaction,view=receive"`
	// AliasForwardReturn (M12.5) is the local part of the reverse-path every
	// forwarded copy leaves with, at the domain of the received address. A
	// failure behind the forward then comes back to that mailbox and never
	// shows the originator the destination.
	AliasForwardReturn string `cfg:"lookup.alias_forward_return,maxlen=64,reload=restart,view=queue"`
	// AliasSelfTarget (M5.3) decides an alias that names itself among its
	// targets (anna → anna, ben): loop (default) defers the RCPT like any
	// loop; mailbox delivers to the address's own mailbox and expands the
	// other targets, like a Postfix virtual alias that maps to itself. A
	// target that names an alias further up the path stays a loop.
	AliasSelfTarget string `cfg:"lookup.alias_self_target,enum=loop|mailbox,default=loop,reload=next_transaction,view=receive"`
	// RecipientDelimiter (M5) lists the characters that start an address
	// extension, such as "+" in user+tag@example.org, like Postfix
	// recipient_delimiter: the recipient directory and the alias map are
	// asked for the address without its extension when the full one
	// misses, and an alias found that way passes the extension on to its
	// targets.
	RecipientDelimiter string `cfg:"lookup.recipient_delimiter,maxlen=8,reload=next_transaction,view=receive|deliver"`
	// Canonical rewrites envelope addresses one to one
	// (ARCHITECTURE "Canonical rewriting and automatic blind copies").
	CanonicalClasses   []string `cfg:"canonical.classes,enum=envelope_sender|envelope_recipient|header_sender|header_recipient,max=4,reload=next_transaction,view=receive"`
	CanonicalSenderMap string   `cfg:"canonical.sender_map_ref,maxlen=255,reload=next_transaction,view=receive"`
	CanonicalRcptMap   string   `cfg:"canonical.recipient_map_ref,maxlen=255,reload=next_transaction,view=receive"`
	CanonicalMap       string   `cfg:"canonical.map_ref,maxlen=255,reload=next_transaction,view=receive"`
	// BccRules add hidden automatic copies (ARCHITECTURE "Canonical
	// rewriting and automatic blind copies").
	BccRules        []BccRule       `cfg:"bcc.rules,max=64,reload=next_transaction,view=receive"`
	RoutingDefaults RoutingDefaults `cfg:"routing.defaults,reload=next_transaction,view=receive|queue"`

	// Authentication selects the service that checks SMTP AUTH; the
	// capability fields narrow the mechanisms a listener offers.
	Authentication     Authentication   `cfg:"smtpd.authentication,reload=next_session,view=receive"`
	AuthDefaultMechs   []string         `cfg:"smtpd.auth_capabilities_default_mechanisms,enum=OAUTHBEARER|XOAUTH2|PLAIN|LOGIN,later=EXTERNAL,max=4,reload=next_session,view=receive"`
	AuthCapabilityRule []AuthCapability `cfg:"smtpd.auth_capabilities_rules,max=64,reload=next_session,view=receive"`

	Staging           Staging  `cfg:"cleanup.staging,required,reload=restart,view=cleanup"`
	CleanupParallel   int64    `cfg:"cleanup.max_parallel,min=1,max=10000,default=16,reload=restart,view=cleanup"`
	CleanupWaiting    int64    `cfg:"cleanup.max_waiting,min=0,max=10000,default=8,reload=restart,view=cleanup"`
	CleanupWait       Duration `cfg:"cleanup.wait_timeout,min=10ms,max=1m,default=500ms,reload=next_session,view=receive|cleanup"`
	MaxFinalRecipient int64    `cfg:"cleanup.max_final_recipients,min=1,max=100000,default=1000,reload=next_transaction,view=receive|cleanup"`
	// BeforeQueueRules run in cleanup once the whole message is staged,
	// before it is sealed (ARCHITECTURE "Pre-queue cleanup", step 4);
	// BeforeQueueDefault applies at the normal end of the list.
	BeforeQueueDefault string        `cfg:"cleanup.before_queue_default,enum=permit|reject|defer,default=permit,reload=next_transaction,view=cleanup"`
	BeforeQueueRules   []CleanupRule `cfg:"cleanup.before_queue_rules,max=256,reload=next_transaction,view=cleanup"`

	// Signing signs with DKIM what the instance's own users and hosts send, and
	// seals with ARC what it passes on (M17.4).
	Signing Signing `cfg:"cleanup.signing,reload=next_transaction,view=cleanup"`

	Store QueueStore `cfg:"queue.store,required,reload=restart,view=queue"`
	// ReserveBytes is the free space the file store's file system keeps for its
	// journal and reports; below it new messages wait outside (M15.1).
	ReserveBytes   int64         `cfg:"queue.reserve_bytes,min=0,max=1125899906842624,reload=restart,view=queue"`
	Lease          LeaseTerms    `cfg:"queue.lease,reload=restart,view=queue|deliver"`
	Overload       QueueOverload `cfg:"queue.overload,reload=next_transaction,view=queue"`
	HandoffTimeout Duration      `cfg:"queue.handoff_timeout,min=1s,max=10m,default=10s,reload=next_transaction,view=receive|cleanup|queue"`
	Retry          Retry         `cfg:"queue.retry,reload=next_attempt,view=queue"`
	Concurrency    Concurrency   `cfg:"queue.concurrency,reload=next_attempt,view=queue"`
	// Hold bounds and watches what is held (M13.1); HoldNotifyByMail sends
	// the postmaster a digest beside the log and the gauges.
	Hold             HoldArea `cfg:"queue.hold,reload=restart,view=queue"`
	HoldNotifyByMail bool     `cfg:"queue.hold_notify_by_mail_enabled,default=false,reload=restart,view=queue"`
	// GRPCRelay is the instance's gRPC relay listener (M8.1). The limits
	// beside it bound the handoffs of one process: MaxActive those under way,
	// received in the receive role and sent in deliver; the others are the
	// sender's: per relay host, waiting for a slot, and for how long.
	GRPCRelay        GRPCRelay           `cfg:"grpc.relay,reload=next_session,view=receive"`
	JMAPSubmit       JMAPSubmit          `cfg:"jmap.submit,reload=next_session,view=receive"`
	GRPCMaxActive    int64               `cfg:"grpc.max_active_transfers,min=1,max=10000,default=32,reload=restart,view=receive|deliver"`
	GRPCMaxPerEgress int64               `cfg:"grpc.max_active_per_egress,min=1,max=10000,default=8,reload=restart,view=deliver"`
	GRPCMaxWaiting   int64               `cfg:"grpc.max_waiting,min=0,max=10000,default=0,reload=restart,view=deliver"`
	GRPCWait         Duration            `cfg:"grpc.wait_timeout,min=1ms,max=1m,default=200ms,reload=restart,view=deliver"`
	GRPCPolicy       GRPCKeepalivePolicy `cfg:"grpc.keepalive_policy,reload=restart,view=receive"`
	PerService       PerService          `cfg:"routing.per_service,reload=restart,view=receive|queue"`
	// Classes are the delivery classes a queue.classify binding may
	// suggest, RetryProfiles the profiles a queue.retry binding may, and
	// MaxPace bounds a queue.pace brake (M7.1).
	Classes       map[string]QueueClass   `cfg:"queue.classes,max=64,reload=next_attempt,view=queue"`
	RetryProfiles map[string]RetryProfile `cfg:"queue.retry_profiles,max=64,reload=next_attempt,view=queue"`
	MaxPace       Duration                `cfg:"queue.max_pace_duration,min=1s,max=24h,default=10m,reload=next_attempt,view=queue"`

	EHLOName string `cfg:"smtp.ehlo_name,format=hostname,reload=next_attempt,view=queue|deliver"`
	// BindIPv4 and BindIPv6 bind outbound connections per family: auto
	// (default), disabled or a local address (M3.4 WP-6).
	// SourceIPLimits bound the RCPT commands sent from one source
	// address in total; RateStateDirectory holds this egress's durable
	// counters, owned exclusively (M3.4 WP-8).
	SourceIPLimits     map[string]RateWindow `cfg:"smtp.source_ip_limits,max=256,reload=restart,view=deliver"`
	RateStateDirectory string                `cfg:"smtp.rate_state_directory,format=abspath,reload=restart,view=deliver"`
	// RateLimitsRef activates admission quota profiles, at most one per
	// key type; OnRateLimitExceeded is defer (M3.4 WP-8b).
	RateLimitsRef       []string `cfg:"smtpd.rate_limits_ref,max=2,maxlen=64,reload=restart,view=queue"`
	OnRateLimitExceeded string   `cfg:"smtpd.on_rate_limit_exceeded,enum=defer,default=defer,reload=restart,view=queue"`
	BindIPv4            string   `cfg:"smtp.bind_ipv4,maxlen=64,reload=next_attempt,view=queue|deliver"`
	BindIPv6            string   `cfg:"smtp.bind_ipv6,maxlen=64,reload=next_attempt,view=queue|deliver"`
	MaxParallel         int64    `cfg:"smtp.max_parallel,min=1,max=10000,default=32,reload=next_attempt,view=deliver"`
	// Timeouts bound the steps of outbound sessions (M11.2).
	SMTPTimeouts SMTPTimeouts `cfg:"smtp.timeouts,reload=next_attempt,view=deliver"`
	// OutboundHooks are the registrations called at the outbound stages
	// route, transmit and delivery, in this order (MTA Hooks -03 §2.4;
	// M3.3 WP-7). Deliver takes them at start.
	OutboundHooks []string `cfg:"smtp.outbound_hooks,maxlen=255,max=16,reload=next_attempt,view=deliver"`
	// DKIM2 is the DKIM2 daemon of the instance (M3.5 WP-7c2): deliver
	// signs submitted mail through it. Other operations follow.
	DKIM2 DKIM2Daemon `cfg:"dkim2.daemon,reload=restart,view=receive|deliver|queue"`
	// RouteSelection chooses the route of an unbound recipient before
	// its first attempt, entry by entry; the first concrete choice wins
	// and is bound for good (ARCHITECTURE "Recipient and sender routing
	// sequence"; M3.4 WP-9a).
	RouteSelection []RouteChoice `cfg:"smtp.route_selection,max=32,reload=next_attempt,view=deliver"`
	// OutboundTLS are the policies smtp.policy_map_ref names (M12.2).
	OutboundTLS map[string]OutboundTLS `cfg:"smtp.tls_profiles,max=1000,reload=next_attempt,view=deliver"`
	// RouteGroups and SenderRoutes choose for external recipients that
	// route selection left on the relay host (M12.1).
	RouteGroups  map[string]RouteGroup `cfg:"smtp.route_groups,max=64,reload=next_attempt,view=deliver"`
	SenderRoutes []SenderRoute         `cfg:"smtp.sender_routes,max=64,reload=next_attempt,view=deliver"`
	// DNSProfile names the resolver profile of mx routes (M3.4 WP-2b).
	DNSProfile Ref `cfg:"dns.profile_ref,ref=dns_profiles,reload=restart,view=deliver"`
	// DNSCheckProfile is the resolver of receive's DNS checks (M5): the
	// unknown_* uses of MAIL and RCPT rules.
	DNSCheckProfile Ref `cfg:"smtpd.dns_profile_ref,ref=dns_profiles,reload=next_transaction,view=receive"`
	// STSStateDirectory keeps the MTA-STS policies in force across
	// restarts, one subdirectory per resolver profile (RFC 8461 §5.1;
	// release gate 18). Required with a resolver profile; the deliver
	// processes of the instance on one host share it.
	STSStateDirectory string `cfg:"smtp.sts_state_directory,format=abspath,reload=restart,view=deliver"`
	// STSStateProfile keeps them in PostgreSQL instead, for deliver
	// processes on several hosts (M12.3).
	STSStateProfile Ref `cfg:"smtp.sts_state_profile_ref,ref=postgresql_profiles,reload=restart,view=deliver"`
	// TLSRPTOrganization names the reporting organization whose service
	// receives this instance's TLS findings; empty records none (M3.4
	// WP-7a).
	TLSRPTOrganization Ref `cfg:"tlsrpt.organization_ref,ref=tlsrpt_organizations,reload=restart,view=deliver"`
	// SelfEndpoints name this instance as a mail exchanger by host name
	// or address; with core.hostname they prune the
	// own MX level and every worse one (M3.4 WP-2b; only port 25 entries
	// apply to mx routes). No fixed route connects to one of them or to a
	// listener (M10.1).
	SelfEndpoints []string `cfg:"smtp.self_endpoints,format=hostport,max=64,reload=next_attempt,view=deliver"`
	// MXLimits bound one delivery pass over the mail exchangers.
	MXLimits MXLimits `cfg:"smtp.mx_limits,reload=next_attempt,view=deliver"`
	// TargetOutage pauses an endpoint after consecutive connection or
	// handshake failures; the queue manager applies it (M2.4).
	TargetOutage TargetOutage `cfg:"smtp.target_outage,reload=restart,view=queue|deliver"`

	RuntimeDirectory string   `cfg:"core.runtime_directory,format=abspath,reload=restart,view=receive|cleanup|queue|deliver"`
	IPC              IPCPeers `cfg:"core.ipc,reload=restart,view=receive|cleanup|queue|deliver"`
	// MetricsFile is where the queue role writes its bounded metrics for
	// a Prometheus textfile collector (M1), an alternative to scraping.
	MetricsFile string `cfg:"prometheus.textfile,format=abspath,reload=restart,view=queue"`
	// Prometheus names each role's scrape listener (M4.5 WP-4); a role
	// without one serves no metrics over HTTP.
	Prometheus PrometheusListeners `cfg:"prometheus.listeners,reload=restart,view=receive|cleanup|queue|deliver"`
}

// Prometheus configures the scrape listeners: the path, the time one
// scrape may take and, optionally, mutual TLS (telemetry contract,
// "Configuration design").
type Prometheus struct {
	Path          string   `cfg:"prometheus.path,format=abspath,maxlen=64,default=/metrics,reload=restart"`
	ScrapeTimeout Duration `cfg:"prometheus.scrape_timeout,min=100ms,max=1m,default=3s,reload=restart"`
	// TLSProfile, when set, serves HTTPS and requires a verified client
	// certificate (tls.client_auth: require_and_verify).
	TLSProfile Ref `cfg:"prometheus.tls_profile_ref,ref=tls_profiles,reload=restart"`
}

// OTelBatch bounds the asynchronous export of spans and log records.
type OTelBatch struct {
	BufferSpans int64    `cfg:"otel.buffer_spans,min=16,max=1000000,default=2048,reload=restart"`
	BatchSpans  int64    `cfg:"otel.batch_spans,min=1,max=10000,default=256,reload=restart"`
	Interval    Duration `cfg:"otel.interval,min=100ms,max=1m,default=2s,reload=restart"`
	Timeout     Duration `cfg:"otel.timeout,min=100ms,max=30s,default=3s,reload=restart"`
}

// OTelTLS selects the client TLS profile of OTLP export: its CA file
// verifies the collector, and its first certificate, if any, is the
// client certificate.
type OTelTLS struct {
	TLSProfile Ref `cfg:"otel.tls_profile_ref,ref=tls_profiles,reload=restart"`
}

// PrometheusListeners are the scrape listeners of one instance's roles,
// host:port each, so every role process serves its own metrics.
type PrometheusListeners struct {
	Receive string `cfg:"prometheus.receive,format=hostport,reload=restart,view=receive"`
	Cleanup string `cfg:"prometheus.cleanup,format=hostport,reload=restart,view=cleanup"`
	Queue   string `cfg:"prometheus.queue,format=hostport,reload=restart,view=queue"`
	Deliver string `cfg:"prometheus.deliver,format=hostport,reload=restart,view=deliver"`
}

// IPCPeers lists, per socket, the user IDs that may connect. An empty list
// allows only the serving role's own user.
type IPCPeers struct {
	Cleanup      []int64 `cfg:"core.cleanup_peer_uids,max=64,reload=restart,view=cleanup|queue"`
	QueueIngest  []int64 `cfg:"core.queue_ingest_peer_uids,max=64,reload=restart,view=queue"`
	QueueDeliver []int64 `cfg:"core.queue_deliver_peer_uids,max=64,reload=restart,view=queue"`
	// CleanupUID and QueueUID are the users that serve the cleanup and the
	// queue sockets. A client connects only to a server of that user; -1
	// means the client's own user. The queue view carries QueueUID for the
	// management commands, which check who serves the admin socket.
	CleanupUID int64 `cfg:"core.cleanup_uid,min=-1,max=4294967295,default=-1,reload=restart,view=receive|queue"`
	QueueUID   int64 `cfg:"core.queue_uid,min=-1,max=4294967295,default=-1,reload=restart,view=cleanup|queue|deliver|receive"`
}

// Listener is one SMTP, submission or LMTP listener of an instance.
type Listener struct {
	Protocol  string   `cfg:"smtpd.protocol,required,enum=smtp|submission|lmtp,reload=next_session"`
	Addresses []string `cfg:"smtpd.addresses,required,nonempty,max=16,format=ip,reload=next_session,view=receive|deliver"`
	Port      int64    `cfg:"smtpd.port,required,min=1,max=65535,reload=next_session,view=receive|deliver"`
	// MaxConnections defaults to the instance smtpd.max_connections.
	MaxConnections int64 `cfg:"smtpd.max_connections,min=1,max=1000000,reload=next_session"`
	// TLSProfile names a tls.profiles entry; TLSMode selects how it is
	// used (RFC 3207 STARTTLS, or implicit TLS per RFC 8314 §3.3).
	TLSProfile Ref    `cfg:"smtpd.tls_profile_ref,ref=tls_profiles,reload=next_session"`
	TLSMode    string `cfg:"smtpd.tls_mode,enum=none|starttls|starttls_required|implicit,default=none,reload=next_session"`
	// IdentityMap (M10.4) names the lookup.maps entry that maps the SHA-256
	// of a verified client certificate's public key (SPKI) to the partner
	// smtpd.partner compares. It grants nothing by itself.
	IdentityMap string `cfg:"smtpd.identity_map_ref,maxlen=255,reload=next_transaction"`
	// TraceClient hide leaves the client's address and hello name out of
	// the Received field of mail from this listener (M5), such as a
	// submission listener whose users' addresses stay private (RFC 5321
	// §7.6).
	TraceClient string `cfg:"smtpd.trace_client,enum=show|hide,default=show,reload=next_session"`
	// GreetingDelay (M5) waits before the 220 greeting and refuses a
	// client that talks first (RFC 5321 §4.3.1), like Postfix "sleep"
	// before the greeting or postscreen's pregreet test; without it the
	// greeting comes at once.
	GreetingDelay Duration `cfg:"smtpd.greeting_delay,max=30s,reload=next_session"`
	// RejectUnauthPipelining (M5) closes a session that pipelines a
	// command it may not, like Postfix reject_unauth_pipelining.
	RejectUnauthPipelining bool `cfg:"smtpd.reject_unauth_pipelining,reload=next_session"`
	// ClientWorkarounds tolerate named protocol errors of mail programs on
	// a submission listener; without them it keeps to the RFC.
	// whitespace-before-path accepts spaces before the path of MAIL and
	// RCPT (RFC 5321 §3.3 forbids them).
	ClientWorkarounds []string `cfg:"smtpd.client_workarounds,enum=whitespace-before-path,max=16,reload=next_session"`
	// AuthMechanisms are the SASL mechanisms a submission listener offers
	// after TLS, in EHLO order, before the capability rules narrow them.
	AuthMechanisms []string `cfg:"smtpd.auth_mechanisms,enum=OAUTHBEARER|XOAUTH2|PLAIN|LOGIN,later=EXTERNAL,max=4,reload=next_session"`
	// MilterService is the Milter macro {daemon_name}; without it the
	// instance host name applies. It names the service and grants no
	// right.
	MilterService string `cfg:"smtpd.milter_service,maxlen=64,reload=next_session"`
	// RemoveBcc removes every Bcc field from messages of this submission
	// listener before cleanup, for a JMAP service that relays its
	// EmailSubmission copies here (RFC 8621 §7.5; M4.2 WP-1).
	RemoveBcc bool `cfg:"smtpd.remove_bcc,reload=next_session"`
	// AddMissingHeaders adds a Date and a Message-ID field to a message
	// without one before the end-of-message stage, like Postfix
	// always_add_missing_headers (M5; RFC 6409 §8.2, §8.3).
	AddMissingHeaders bool `cfg:"smtpd.add_missing_headers,reload=next_session"`
	// Prepared (M6.1) marks the private input of copies a forwarding
	// service already prepared, like Postfix's srsmail-prepared smtpd
	// with receive_override_options=no_address_mappings,no_milters,
	// no_header_body_checks: no DKIM2 verification, canonical rewriting,
	// alias expansion, automatic blind copies or cleanup content rules,
	// and only static rules apply to it (validate_prepared.go).
	Prepared bool `cfg:"smtpd.prepared,reload=next_session"`
	// OfferRequireTLS advertises REQUIRETLS (RFC 8689) inside TLS. A
	// listener whose recipients sit behind a final hop that cannot meet the
	// requirement turns it off, so a sender never gets a late 5.7.10 for a
	// requirement the listener accepted; the MAIL parameter is then unknown.
	OfferRequireTLS bool `cfg:"smtpd.offer_requiretls,default=true,reload=next_session"`
	// PreparedClients are the CIDR prefixes of the forwarding service's
	// egress, required with Prepared: only a client there gets the
	// exemptions, any other connection is refused at the greeting.
	PreparedClients []string `cfg:"smtpd.prepared_client_ip_in,format=cidr,max=64,reload=next_session"`
	// PreparedGrantKey is the key, at least 32 bytes, the forwarding
	// service signs a grant with for each copy (internal/copygrant): with
	// it the listener announces XCOPY, takes no copy without a valid grant
	// and answers a repeated one with the first queue ID.
	PreparedGrantKey Secret `cfg:"smtpd.prepared_grant_key,reload=next_session"`
	// RedirectAccounts (M6.1) are the account IDs of mailbox servers that
	// relay their Sieve redirects on this listener: only a message such
	// an account submitted after its own login (no PLAIN authorization
	// identity) may send a recipient through an srsmail redirect route
	// by its marker; from any other client, here or on another listener,
	// the marker is a client's text and the message takes the route's
	// unmarked route.
	RedirectAccounts []string `cfg:"smtpd.redirect_accounts,max=16,maxlen=256,reload=next_session"`
	// AuthProxyAccounts are the account IDs of services that may name
	// another user as PLAIN authorization identity on this listener; the
	// user is resolved with Nauthilus and the job carries the user's
	// account (RFC 4616 §2; M4.2 WP-2).
	AuthProxyAccounts []string `cfg:"smtpd.auth_proxy_accounts,max=16,maxlen=256,reload=next_session"`
	// AuthProxyDomains bounds whom those services may name: the
	// authorization identity's domain must be one of them. Required with AuthProxyAccounts.
	AuthProxyDomains []string `cfg:"smtpd.auth_proxy_domains,max=64,format=hostname,reload=next_session"`
	// ProxyProtocol makes the listener expect a PROXY protocol header
	// from a trusted proxy before anything else (ARCHITECTURE "Optional
	// PROXY protocol per listener").
	ProxyProtocol ProxyProtocol `cfg:"smtpd.proxy_protocol,reload=next_session"`
	// XClient offers XCLIENT to trusted SMTP intermediaries (ARCHITECTURE
	// "Optional SMTP provenance information"); never LOGIN.
	XClient XClient `cfg:"smtpd.xclient,reload=next_session"`
	// XForward takes the origin of a message from trusted internal hops
	// (XFORWARD, M11.3), for tracing only.
	XForward XForward `cfg:"smtpd.xforward,reload=next_session"`
}

// XForward names the hops whose socket address may forward a message's
// origin, and the attributes they may set.
type XForward struct {
	TrustedPeers []string `cfg:"smtpd.trusted_peers,format=cidr,max=64,reload=next_session"`
	Attributes   []string `cfg:"smtpd.attributes,enum=NAME|ADDR|PORT|PROTO|HELO|IDENT|SOURCE,max=7,reload=next_session"`
}

// XClient names the intermediaries whose socket address may replace the
// client view, and the attributes they may set.
type XClient struct {
	TrustedPeers []string `cfg:"smtpd.trusted_peers,format=cidr,max=64,reload=next_session"`
	Attributes   []string `cfg:"smtpd.attributes,enum=NAME|ADDR|PORT|PROTO|HELO,max=5,reload=next_session"`
}

// ProxyProtocol is a listener's PROXY protocol mode: none, or a required
// header of one version from one of the trusted peers.
type ProxyProtocol struct {
	Version       string   `cfg:"smtpd.version,enum=none|v1|v2,default=none,reload=next_session"`
	TrustedPeers  []string `cfg:"smtpd.trusted_peers,format=cidr,max=64,reload=next_session"`
	HeaderTimeout Duration `cfg:"smtpd.header_timeout,min=100ms,max=30s,default=3s,reload=next_session"`
}

// Authentication names the instance's authentication service.
type Authentication struct {
	Provider   string   `cfg:"smtpd.provider,enum=nauthilus,default=nauthilus,reload=next_session"`
	ProfileRef Ref      `cfg:"smtpd.auth_profile_ref,ref=nauthilus.profiles,reload=next_session"`
	Timeout    Duration `cfg:"smtpd.timeout,min=100ms,max=1m,default=5s,reload=next_session"`
	// MaxAttempts bounds the checks of one session; the next AUTH closes
	// it with 421.
	MaxAttempts int64 `cfg:"smtpd.max_attempts_per_session,min=1,max=20,default=3,reload=next_session"`
}

// AuthCapability narrows the offered mechanisms for matching sessions. The
// first rule whose conditions all hold applies; without one the instance
// default mechanisms apply.
type AuthCapability struct {
	When  AuthCondition `cfg:"smtpd.when,required,reload=next_session"`
	Allow []string      `cfg:"smtpd.allow_mechanisms,required,nonempty,enum=OAUTHBEARER|XOAUTH2|PLAIN|LOGIN,later=EXTERNAL,max=4,reload=next_session"`
}

// AuthCondition is a conjunction; an absent field does not constrain.
type AuthCondition struct {
	Listeners []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=next_session"`
	// ClientIPs are CIDR prefixes of the client's socket address.
	ClientIPs []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=next_session"`
	// CertVerified true requires a client certificate that verified
	// against the listener's tls.client_ca_file; false does not constrain.
	CertVerified bool `cfg:"smtpd.tls_client_cert_verified,default=false,reload=next_session"`
}

// NauthilusProfile is one Nauthilus deployment: the gRPC password path
// and the OAuth 2.0 introspection path. Each path is present when its
// endpoint is set.
type NauthilusProfile struct {
	Password NauthilusPassword `cfg:"nauthilus.password,reload=restart"`
	OAuth    NauthilusOAuth    `cfg:"nauthilus.oauth,reload=restart"`
}

// NauthilusPassword checks PLAIN and LOGIN credentials with
// nauthilus.auth.v1.AuthService/Authenticate over TLS.
type NauthilusPassword struct {
	// Tenant (M10.4) names the Nauthilus tenant of every password check and
	// identity lookup; empty is the listener's default tenant.
	Tenant   string `cfg:"nauthilus.tenant,maxlen=63,reload=restart"`
	Protocol string `cfg:"nauthilus.protocol,enum=grpc,default=grpc,reload=restart"`
	Endpoint string `cfg:"nauthilus.endpoint,format=hostport,reload=restart"`
	// ServerName is the name the server's certificate must carry; the
	// default is the endpoint's host.
	ServerName  string               `cfg:"nauthilus.server_name,format=hostname,reload=restart"`
	TLSProfile  Ref                  `cfg:"nauthilus.tls_profile_ref,ref=tls_profiles,reload=restart"`
	ServiceAuth NauthilusServiceAuth `cfg:"nauthilus.service_auth,reload=restart"`
	// AccountIDSource names the response field that names the attribute
	// holding the stable account ID; the typed name is never used.
	AccountIDSource string `cfg:"nauthilus.account_id_source,enum=account_field|unique_user_id_field,default=account_field,reload=restart"`
}

// NauthilusServiceAuth is SwitchPost's own credential at Nauthilus.
// Its fields take the class of the field that holds it: restart for
// the password path, next_transaction for a policy target.
type NauthilusServiceAuth struct {
	Method   string `cfg:"nauthilus.method,enum=basic|bearer|client_credentials,reload=parent"`
	Username Secret `cfg:"nauthilus.username,reload=parent"`
	Password Secret `cfg:"nauthilus.password,reload=parent"`
	Token    Secret `cfg:"nauthilus.token,reload=parent"`
	// The client credentials grant (RFC 6749 §4.4), password path only.
	TokenURL     string   `cfg:"nauthilus.token_url,format=httpsurl,reload=parent"`
	ClientID     Secret   `cfg:"nauthilus.client_id,reload=parent"`
	ClientSecret Secret   `cfg:"nauthilus.client_secret,reload=parent"`
	ClientAuth   string   `cfg:"nauthilus.client_auth,enum=client_secret_basic|client_secret_post,reload=parent"`
	Scopes       []string `cfg:"nauthilus.scopes,max=16,maxlen=128,reload=parent"`
}

// clientSet reports any field of the client credentials grant.
func (a NauthilusServiceAuth) clientSet() bool {
	return a.TokenURL != "" || a.ClientID.IsSet() || a.ClientSecret.IsSet() || a.ClientAuth != "" || len(a.Scopes) > 0
}

// NauthilusPolicy is one nauthilus.policies entry: a target of
// nauthilus.policy.v1 PolicyDecisionService/Evaluate (grpc) or POST
// /api/v1/policy/decisions (https), always over TLS with SwitchPost's
// own credential. The subject (the account after a login) and the
// resource (the recipient at RCPT) always go out; of the input
// attributes only those listed, which the Nauthilus client profile must
// allow.
type NauthilusPolicy struct {
	Protocol    string               `cfg:"nauthilus.protocol,enum=grpc|https,default=grpc,reload=next_transaction"`
	Endpoint    string               `cfg:"nauthilus.endpoint,required,maxlen=4096,reload=next_transaction"`
	TLSProfile  Ref                  `cfg:"nauthilus.tls_profile_ref,required,ref=tls_profiles,reload=next_transaction"`
	ServiceAuth NauthilusServiceAuth `cfg:"nauthilus.service_auth,reload=next_transaction"`
	Namespace   string               `cfg:"nauthilus.namespace,required,maxlen=128,reload=next_transaction"`
	Action      string               `cfg:"nauthilus.action,required,maxlen=128,reload=next_transaction"`
	Timeout     Duration             `cfg:"nauthilus.timeout,min=10ms,max=30s,default=2s,reload=next_transaction"`
	Attributes  []string             `cfg:"nauthilus.attributes,enum=stage|listener|client_ip|helo_name|sender|recipient|recipient_count|authenticated|account|tls_version|size,max=11,reload=next_transaction"`
}

// NauthilusOAuth checks XOAUTH2 and OAUTHBEARER bearer tokens with
// OAuth 2.0 token introspection (RFC 7662).
type NauthilusOAuth struct {
	IntrospectionURL string              `cfg:"nauthilus.introspection_url,format=httpsurl,reload=restart"`
	TLSProfile       Ref                 `cfg:"nauthilus.tls_profile_ref,ref=tls_profiles,reload=restart"`
	ServiceAuth      IntrospectionClient `cfg:"nauthilus.service_auth,reload=restart"`
	AccountClaim     string              `cfg:"nauthilus.account_claim,maxlen=64,reload=restart"`
	Issuer           string              `cfg:"nauthilus.issuer,maxlen=512,reload=restart"`
	Audience         string              `cfg:"nauthilus.audience,maxlen=512,reload=restart"`
	Scope            string              `cfg:"nauthilus.scope,maxlen=128,reload=restart"`
}

// IntrospectionClient is SwitchPost's client credential at the
// introspection endpoint (RFC 6749 §2.3.1).
type IntrospectionClient struct {
	Method       string `cfg:"nauthilus.method,enum=client_secret_basic,default=client_secret_basic,reload=restart"`
	ClientID     Secret `cfg:"nauthilus.client_id,reload=restart"`
	ClientSecret Secret `cfg:"nauthilus.client_secret,reload=restart"`
}

// TLSProfile is a TLS profile: a listener uses its certificates and
// client authentication, a client its CA file and, if present, its first
// certificate. Files are read by the role that uses them, at its start.
type TLSProfile struct {
	MinVersion   string           `cfg:"tls.min_version,enum=1.2|1.3,default=1.2,reload=restart"`
	Certificates []TLSCertificate `cfg:"tls.certificates,max=8,reload=restart"`
	// SNI (M10.4) names certificates for the server names clients ask for;
	// any other name, or none, gets Certificates. It selects certificates
	// only.
	SNI    map[string]TLSName `cfg:"tls.sni,max=1000,reload=restart"`
	Reload TLSReload          `cfg:"tls.reload,reload=restart"`
	// ClientAuth: verify_if_given requests a certificate and records
	// whether it verified; only require_and_verify fails the handshake.
	// request (M5) asks for a certificate without a CA, for
	// smtpd.tls_client_fingerprint_in alone.
	ClientAuth   string `cfg:"tls.client_auth,enum=none|request|verify_if_given|require_and_verify,default=none,reload=restart"`
	ClientCAFile string `cfg:"tls.client_ca_file,format=abspath,reload=restart"`
	// ClientCRLFile (M5) holds CRLs of the client CA; a client certificate
	// it revokes, or whose issuer's CRL there expired, does not verify
	// and matches no fingerprint. It is read again when it changes.
	ClientCRLFile string `cfg:"tls.client_crl_file,format=abspath,reload=restart"`
	// CAFile verifies servers when the profile is used by a client; the
	// system roots apply without it.
	CAFile string `cfg:"tls.ca_file,format=abspath,reload=restart"`
	// VerifyServer must stay true: a client always verifies the server.
	VerifyServer bool `cfg:"tls.verify_server,default=true,reload=restart"`
}

// TLSName holds the certificates of one tls.sni name.
type TLSName struct {
	Certificates []TLSCertificate `cfg:"tls.certificates,required,nonempty,max=8,reload=restart"`
}

// TLSReload sets how often the first handshake afterwards looks for changed
// certificate and key files (M10.4).
type TLSReload struct {
	CheckInterval Duration `cfg:"tls.check_interval,min=1s,max=24h,default=5m,reload=restart"`
}

// TLSCertificate is a certificate chain and its private key.
type TLSCertificate struct {
	Chain      Secret `cfg:"tls.chain,required,reload=restart"`
	PrivateKey Secret `cfg:"tls.private_key,required,reload=restart"`
}

// DelayNotice configures the one delay notice per eligible recipient
// still pending After acceptance.
type DelayNotice struct {
	Enabled bool     `cfg:"dsn.enabled,default=true,reload=next_attempt"`
	After   Duration `cfg:"dsn.after,min=1s,max=744h,default=4h,reload=next_attempt"`
}

// FailureReport is the scope of the returned original in a generated
// report with a final failure: DefaultReturn applies without RET, and a
// complete return is limited to MaxFullMessageBytes.
type FailureReport struct {
	DefaultReturn       string `cfg:"dsn.default_return,enum=headers|full,default=headers,reload=next_attempt"`
	MaxFullMessageBytes int64  `cfg:"dsn.max_full_message_bytes,min=1,max=16777216,default=1048576,reload=next_attempt"`
}

// DSNTemplate overrides the human-readable text of failure and delay
// reports; a missing type or field keeps the English default.
type DSNTemplate struct {
	Failure DSNText `cfg:"dsn.failure,reload=next_attempt"`
	Delay   DSNText `cfg:"dsn.delay,reload=next_attempt"`
}

// DSNText is one report type's subject and per-recipient paragraph. The
// subject may use {queue_id}; the body also {recipient}, {reason} and
// {status_code} (ValidateDSNText).
type DSNText struct {
	Subject string `cfg:"dsn.subject,maxlen=150,reload=next_attempt"`
	Body    string `cfg:"dsn.body,format=text,maxlen=4000,reload=next_attempt"`
}

// SessionLimits bound the work of one SMTP session.
type SessionLimits struct {
	MaxMessageBytes       int64 `cfg:"smtpd.max_message_bytes,min=1024,max=1099511627776,default=52428800,reload=next_session"`
	MaxAcceptedRecipients int64 `cfg:"smtpd.max_accepted_recipients,min=1,max=100000,default=100,reload=next_session"`
	// MaxReceivedHeaders bounds the outer Received fields of incoming
	// content (RFC 5321 §6.3): cleanup counts them and one more refuses
	// the message at the end of DATA with 554 5.4.6 (ARCHITECTURE "Loop
	// detection at the end of the headers on a public MX").
	MaxReceivedHeaders int64 `cfg:"smtpd.max_received_headers,min=1,max=1000,default=100,reload=next_transaction"`
	// The header section and MIME structure cleanup reads (M10.3);
	// content beyond a limit is refused at the end of DATA.
	MaxHeaderBytes  int64 `cfg:"smtpd.max_header_bytes,min=1024,max=1048576,default=1048576,reload=next_transaction"`
	MaxHeaderFields int64 `cfg:"smtpd.max_header_fields,min=10,max=100000,default=5000,reload=next_transaction"`
	MaxMIMEDepth    int64 `cfg:"smtpd.max_mime_depth,min=1,max=100,default=100,reload=next_transaction"`
	MaxMIMEParts    int64 `cfg:"smtpd.max_mime_parts,min=1,max=1000000,default=10000,reload=next_transaction"`
	MaxMIMEBoundary int64 `cfg:"smtpd.max_mime_boundary_bytes,min=70,max=4096,default=2048,reload=next_transaction"`
	// MaxAddressTokens bounds the pieces of one From or Sender field a
	// visible sender check reads; a field with more is unreadable.
	MaxAddressTokens int64 `cfg:"smtpd.max_address_tokens_per_header,min=10,max=1000000,default=10000,reload=next_transaction"`
	// MaxPerDomain bounds the accepted recipients of one domain in a
	// transaction; the next one is for a later transaction (452 4.5.3).
	MaxPerDomain       int64 `cfg:"smtpd.max_recipients_per_domain,min=1,max=100000,default=100000,reload=next_transaction"`
	MaxDataLineBytes   int64 `cfg:"smtpd.max_data_line_bytes,min=1000,max=65536,default=1000,reload=next_session"`
	MaxSessionMessages int64 `cfg:"smtpd.max_session_messages,min=1,max=10000,default=50,reload=next_session"`
	// DecisionHistory is the number of sessions whose decisions the role
	// keeps in memory for an operator's question (M16.1).
	DecisionHistory       int64 `cfg:"smtpd.decision_history,min=0,max=100000,default=1000,reload=restart"`
	MaxCommandBufferBytes int64 `cfg:"smtpd.max_command_buffer_bytes,min=512,max=1048576,default=16384,reload=next_session"`
	MaxPipelinedCommands  int64 `cfg:"smtpd.max_pipelined_commands,min=1,max=1000,default=32,reload=next_session"`
}

// Admission holds the process-local abuse counters of an instance, per
// client address (an IPv6 client by its /64) across listeners and
// reconnects, in sliding windows of Window. Only unauthenticated
// sessions count recipients: an account is bounded by its quotas. Every
// limit has a finite default, so a missing block still bounds the work
// (ARCHITECTURE "Guard settings").
type Admission struct {
	Window Duration `cfg:"smtpd.window,min=1s,max=1h,default=1m,reload=next_session"`
	// MaxConnectionsPerIP bounds the client's open connections,
	// MaxConnectionStarts its new connections, MaxTLSStarts its TLS
	// handshakes (STARTTLS and implicit TLS) and MaxAuthAttempts its AUTH
	// exchanges, failed ones included, each checked before the work.
	MaxConnectionsPerIP int64 `cfg:"smtpd.max_connections_per_ip,min=1,max=1000000,default=50,reload=next_session"`
	MaxConnectionStarts int64 `cfg:"smtpd.max_connection_starts,min=1,max=10000000,default=600,reload=next_session"`
	MaxTLSStarts        int64 `cfg:"smtpd.max_tls_starts,min=1,max=10000000,default=600,reload=next_session"`
	MaxAuthAttempts     int64 `cfg:"smtpd.max_auth_attempts,min=1,max=10000000,default=120,reload=next_session"`
	// MaxRcptAttempts bounds RCPT commands, refused ones included.
	MaxRcptAttempts int64 `cfg:"smtpd.max_rcpt_attempts,min=1,max=10000000,default=3000,reload=next_session"`
	// MaxRcptRejections bounds recipients refused as unknown or as relay
	// denied: the recipient harvesting defense.
	MaxRcptRejections int64 `cfg:"smtpd.max_rcpt_rejections,min=1,max=10000000,default=30,reload=next_session"`
	// RcptExemptClientIPs are CIDR prefixes of clients whose recipients
	// are not counted, such as a backup MX or an internal relay that
	// forwards recipients it cannot check; their connection, TLS and AUTH
	// limits still apply.
	RcptExemptClientIPs []string `cfg:"smtpd.rcpt_exempt_client_ip_in,format=cidr,max=256,reload=next_session"`
	// MaxClientEntries bounds the tracked clients; when every entry is in
	// use, a new client's counted work is refused temporarily.
	MaxClientEntries int64 `cfg:"smtpd.max_client_entries,min=100,max=10000000,default=50000,reload=next_session"`
	// MaxSessionErrors and MaxNonprogressCommands bound one session:
	// failed commands, and commands without a completed message, before
	// it is closed with 421; an accepted message resets both.
	MaxSessionErrors int64 `cfg:"smtpd.max_session_errors,min=1,max=1000,default=10,reload=next_session"`
	// ErrorDelay (M5) makes every reply wait once ErrorDelayAfter failed
	// commands have counted since the last accepted message, like Postfix
	// smtpd_error_sleep_time and smtpd_soft_error_limit; unset never waits.
	ErrorDelay      Duration `cfg:"smtpd.error_delay,max=1m,reload=next_session"`
	ErrorDelayAfter int64    `cfg:"smtpd.error_delay_after,min=1,max=1000,default=10,reload=next_session"`
	// MinDataBytesPerSecond requires message content to arrive at this
	// average rate over the time receive waits for it, after
	// ProgressGrace of such time (below smtpd.timeouts.data).
	MinDataBytesPerSecond  int64    `cfg:"smtpd.min_data_bytes_per_second,min=1,max=1000000000,default=100,reload=next_session"`
	ProgressGrace          Duration `cfg:"smtpd.progress_grace,min=1s,max=2h,default=30s,reload=next_session"`
	MaxNonprogressCommands int64    `cfg:"smtpd.max_nonprogress_commands,min=1,max=10000,default=20,reload=next_session"`
}

// SessionTimeouts bound the phases of one SMTP session.
type SessionTimeouts struct {
	Command Duration `cfg:"smtpd.command,min=10s,max=1h,default=5m,reload=next_session"`
	Data    Duration `cfg:"smtpd.data,min=10s,max=2h,default=10m,reload=next_session"`
	// Session is at most 6h: a prepared acceptance lives at most 6h in
	// the queue, and the content of a session must fit into it.
	Session Duration `cfg:"smtpd.session,min=1m,max=6h,default=1h,reload=next_session"`
	// Handshake bounds a TLS handshake, Stage the external calls of one
	// rule list, EndOfMessage those after the content (M10.3).
	Handshake    Duration `cfg:"smtpd.tls_handshake,min=1s,max=2m,default=30s,reload=next_session"`
	Stage        Duration `cfg:"smtpd.stage,min=1s,max=5m,default=30s,reload=next_transaction"`
	EndOfMessage Duration `cfg:"smtpd.end_of_message,min=1s,max=10m,default=30s,reload=next_transaction"`
	// BeforeQueue bounds cleanup's before_queue list, which never gets more
	// than half of queue.handoff_timeout.
	BeforeQueue Duration `cfg:"smtpd.before_queue,min=100ms,max=5m,default=5m,reload=next_transaction,view=cleanup"`
}

// InboundDomain is a served domain and the route that owns its recipients.
type InboundDomain struct {
	Domain string `cfg:"smtpd.domain,format=hostname,reload=next_transaction"`
	// DomainMap (M5.3) names a keyed lookup.maps entry asked with a
	// domain instead of one Domain, like a Postfix relay_domains map: a
	// hit serves the domain, a miss leaves it to the next entry, an
	// error defers. Entries with smtpd.domain win; the postmaster
	// address, reports and previews know static domains only.
	DomainMap string `cfg:"smtpd.domain_map_ref,maxlen=255,reload=next_transaction"`
	// RecipientService (M17.2) names a lookup.maps entry with lookup.service
	// recipient instead of one Domain: it answers for each address whether the
	// domain is served, whether the recipient exists, its route and its alias
	// targets from one state of its data. Routes are the routes it may choose.
	RecipientService string   `cfg:"smtpd.recipient_service_ref,maxlen=255,reload=next_transaction"`
	Routes           []string `cfg:"smtpd.route_allowlist_ref,maxlen=64,max=256,reload=next_transaction"`
	// Route is where the domain's mail goes; without it routing.defaults
	// name the route for the domain's class (M12.1).
	Route Ref `cfg:"smtpd.route_ref,ref=routes,reload=next_transaction"`
	// RecipientsMap names the lookup.maps entry that lists the domain's
	// recipients: a miss rejects with rcpt.unknown, an error defers with
	// rcpt.lookup_unavailable. Without it every local part is accepted.
	RecipientsMap string `cfg:"smtpd.recipients_map_ref,maxlen=255,reload=next_transaction"`
	// Class (M10.2) says what the domain is, like Postfix's address
	// classes: it selects the reason an unknown recipient is refused with,
	// relay the destination smtpd.destination_in names, and virtual_alias a
	// domain of aliases only.
	Class string `cfg:"smtpd.recipient_class,enum=local|relay|virtual_alias|virtual_mailbox,default=local,reload=next_transaction"`
}

// Staging is the cleanup role's spool for messages before publication.
type Staging struct {
	Directory     string `cfg:"cleanup.directory,required,format=abspath,reload=restart"`
	MaxBytes      int64  `cfg:"cleanup.max_bytes,min=1048576,max=1125899906842624,default=10737418240,reload=next_transaction"`
	MaxConcurrent int64  `cfg:"cleanup.max_concurrent_messages,min=1,max=100000,default=100,reload=next_transaction"`
	// MinFreeBytes (M5) is the free space the staging directory's file
	// system must keep: below it a new message gets 452 4.3.1 before any
	// content, like Postfix queue_minfree; 0 checks nothing.
	MinFreeBytes int64 `cfg:"cleanup.min_free_bytes,min=0,max=1125899906842624,reload=restart"`
}

// PostgreSQLProfile is a database endpoint: the server's Unix socket, or
// since M12.3 a host with verified TLS.
type PostgreSQLProfile struct {
	// Endpoint is the server's socket file, such as
	// /run/postgresql/.s.PGSQL.5432, or host:port.
	Endpoint string `cfg:"postgresql.endpoint,required,reload=restart"`
	// Password is the role's password, read at the start; without it the
	// server identifies the role by peer or certificate authentication.
	Password Secret `cfg:"postgresql.password,reload=restart"`
	// TLSProfile verifies a host endpoint's certificate for its name and may
	// carry a client certificate.
	TLSProfile       Ref      `cfg:"postgresql.tls_profile_ref,ref=tls_profiles,reload=restart"`
	Database         string   `cfg:"postgresql.database,required,maxlen=63,reload=restart"`
	Username         string   `cfg:"postgresql.username,required,maxlen=63,reload=restart"`
	ConnectTimeout   Duration `cfg:"postgresql.connect_timeout,min=100ms,max=1m,default=2s,reload=restart"`
	StatementTimeout Duration `cfg:"postgresql.statement_timeout,min=100ms,max=10m,default=3s,reload=restart"`
	PoolSize         int64    `cfg:"postgresql.pool_size,min=2,max=1000,default=8,reload=restart"`
	// ReservedDispatch are the connections of the pool that accepting mail
	// never takes, so that leases, renewals and results always get one; 0 is
	// a quarter of the pool (M15.3).
	ReservedDispatch int64 `cfg:"postgresql.reserved_dispatch_connections,min=0,max=999,default=0,reload=restart"`
	// Durability is what a confirmed write survives: local a crash of the
	// server, the remote levels also its loss, confirmed by a synchronous
	// standby that has written or applied it (M15.4).
	Durability string `cfg:"postgresql.durability,enum=local|remote_write|remote_apply,default=local,reload=restart"`
}

// LDAPProfile is a directory of the lookup helper (M10.5). The endpoints
// are tried in order; each is host:port or an ldapi socket path.
type LDAPProfile struct {
	Endpoints []string `cfg:"ldap.endpoints,required,nonempty,max=8,maxlen=512,reload=restart"`
	// TLSMode none is for a socket or a loopback address only.
	TLSMode    string `cfg:"ldap.tls_mode,enum=implicit|starttls|none,default=implicit,reload=restart"`
	TLSProfile Ref    `cfg:"ldap.tls_profile_ref,ref=tls_profiles,reload=restart"`
	// Bind external takes the identity from the socket's peer credentials or
	// the client certificate of the TLS profile (RFC 4513 §5.2.3).
	Bind           string   `cfg:"ldap.bind,enum=simple|external|anonymous,default=simple,reload=restart"`
	BindDN         string   `cfg:"ldap.bind_dn,maxlen=1024,reload=restart"`
	BindPassword   Secret   `cfg:"ldap.bind_password,reload=restart"`
	ConnectTimeout Duration `cfg:"ldap.connect_timeout,min=100ms,max=1m,default=2s,reload=restart"`
	IdleTimeout    Duration `cfg:"ldap.idle_timeout,min=1s,max=1h,default=1m,reload=restart"`
	PoolSize       int64    `cfg:"ldap.pool_size,min=1,max=1000,default=8,reload=restart"`
}

// MySQLProfile is a MySQL or MariaDB server of the lookup helper (M10.5).
type MySQLProfile struct {
	// Endpoint is host:port or the server's socket path.
	Endpoint string `cfg:"mysql.endpoint,required,maxlen=512,reload=restart"`
	Database string `cfg:"mysql.database,required,maxlen=64,reload=restart"`
	Username string `cfg:"mysql.username,required,maxlen=80,reload=restart"`
	Password Secret `cfg:"mysql.password,reload=restart"`
	// TLSProfile verifies the server; only a socket or a loopback address
	// may go without.
	TLSProfile       Ref      `cfg:"mysql.tls_profile_ref,ref=tls_profiles,reload=restart"`
	ConnectTimeout   Duration `cfg:"mysql.connect_timeout,min=100ms,max=1m,default=2s,reload=restart"`
	StatementTimeout Duration `cfg:"mysql.statement_timeout,min=100ms,max=10m,default=3s,reload=restart"`
	PoolSize         int64    `cfg:"mysql.pool_size,min=1,max=1000,default=8,reload=restart"`
}

// RedisProfile is one Redis server of the lookup helper (M10.5).
type RedisProfile struct {
	Mode      string   `cfg:"redis.mode,enum=standalone,later=cluster|sentinel,default=standalone,reload=restart"`
	Addresses []string `cfg:"redis.addresses,required,nonempty,max=1,maxlen=512,reload=restart"`
	Username  string   `cfg:"redis.username,maxlen=128,reload=restart"`
	Password  Secret   `cfg:"redis.password,reload=restart"`
	// TLSProfile verifies the server; only a socket or a loopback address
	// may go without.
	TLSProfile     Ref      `cfg:"redis.tls_profile_ref,ref=tls_profiles,reload=restart"`
	Database       int64    `cfg:"redis.database,min=0,max=1000000,default=0,reload=restart"`
	ConnectTimeout Duration `cfg:"redis.connect_timeout,min=100ms,max=1m,default=2s,reload=restart"`
	IdleTimeout    Duration `cfg:"redis.idle_timeout,min=1s,max=1h,default=1m,reload=restart"`
	PoolSize       int64    `cfg:"redis.pool_size,min=1,max=1000,default=8,reload=restart"`
}

// QueueStore selects and bounds the instance's queue store.
type QueueStore struct {
	Type string `cfg:"queue.type,required,enum=file|postgresql,later=redis,reload=restart"`
	// Directory is the file store's directory.
	Directory string `cfg:"queue.directory,format=abspath,reload=restart"`
	// ProfileRef and Namespace select the PostgreSQL store's database and
	// its logical queue.
	ProfileRef  Ref    `cfg:"queue.profile_ref,ref=postgresql.profiles,reload=restart"`
	Namespace   string `cfg:"queue.namespace,maxlen=63,reload=restart"`
	MaxBytes    int64  `cfg:"queue.max_bytes,min=1048576,max=1125899906842624,default=107374182400,reload=restart"`
	MaxMessages int64  `cfg:"queue.max_messages,min=1,max=100000000,default=100000,reload=restart"`
	// Shared lets several queue processes serve one PostgreSQL namespace at
	// once (M15.2); each needs the same setting.
	Shared bool `cfg:"queue.shared,default=false,reload=restart"`
	// AcceptTimeline names the database's history the operator has checked
	// after a promotion or a restore that may have lost confirmed writes
	// (M15.4); without it the queue stays closed.
	AcceptTimeline int64 `cfg:"queue.accept_timeline,min=0,max=4294967295,default=0,reload=restart"`
	// MaxStagedBytes bounds the content of messages that are not published
	// yet, a part of MaxBytes; 0 sets no bound of its own (M15.1).
	MaxStagedBytes int64 `cfg:"queue.max_staged_bytes,min=0,max=1125899906842624,default=10737418240,reload=restart"`
	// OrphanGrace is how long the record of an acceptance outlives its
	// deadline, so that a late question about it still gets its answer.
	OrphanGrace Duration `cfg:"queue.orphan_grace,min=1m,max=168h,default=1h,reload=restart"`
	// ChunkBytes is one row of content in PostgreSQL, ReclaimBatchBytes what
	// one deleting transaction covers and ReclaimInterval how often released
	// content is deleted; the file store has none of them.
	ChunkBytes        int64    `cfg:"queue.chunk_bytes,min=65536,max=4194304,reload=restart"`
	ReclaimBatchBytes int64    `cfg:"queue.reclaim_batch_bytes,min=65536,max=1073741824,reload=restart"`
	ReclaimInterval   Duration `cfg:"queue.reclaim_interval,min=1s,max=1h,reload=restart"`
}

// LeaseTerms are how long deliver holds recipients (M15.1): Duration from each
// renewal, MaxDuration in all.
type LeaseTerms struct {
	Duration      Duration `cfg:"queue.duration,min=15s,max=10m,default=60s,reload=restart"`
	RenewInterval Duration `cfg:"queue.renew_interval,min=5s,max=5m,default=20s,reload=restart"`
	MaxDuration   Duration `cfg:"queue.max_duration,min=2m,max=6h,default=30m,reload=restart"`
}

// QueueOverload throttles and refuses new messages by the occupancy of the
// store's limits (M15.1); 0 switches a step off.
type QueueOverload struct {
	ThrottlePercent int64 `cfg:"queue.throttle_percent,min=0,max=100,default=80,reload=next_transaction"`
	RefusePercent   int64 `cfg:"queue.refuse_percent,min=0,max=100,default=95,reload=next_transaction"`
	// ReleasePercent ends either step, once the occupancy is below it.
	ReleasePercent int64    `cfg:"queue.release_percent,min=1,max=100,default=70,reload=next_transaction"`
	Delay          Duration `cfg:"queue.throttle_delay,min=10ms,max=1m,default=1s,reload=next_transaction"`
}

// Retry controls delivery retry timing.
type Retry struct {
	InitialInterval Duration `cfg:"queue.initial_interval,min=1s,max=24h,default=5m,reload=next_attempt"`
	MaxInterval     Duration `cfg:"queue.max_interval,min=1m,max=168h,default=4h,reload=next_attempt"`
	JitterPercent   int64    `cfg:"queue.jitter_percent,min=0,max=100,default=10,reload=next_attempt"`
	MaxAttempts     int64    `cfg:"queue.max_attempts,min=1,max=10000,default=64,reload=next_attempt"`
	MaxAge          Duration `cfg:"queue.max_age,min=1h,max=720h,default=120h,reload=next_attempt"`
	// DSNMaxAge is the lifetime of a generated report or alert from its
	// own publication; zero inherits MaxAge (M3.5 WP-4).
	DSNMaxAge Duration `cfg:"queue.dsn_max_age,min=1h,max=720h,reload=next_attempt"`
}

// QueueClass is a delivery class: a bound on the parallel deliveries of
// the jobs that carry it, within every other limit (ARCHITECTURE
// "Reports and additional advisory functions").
type QueueClass struct {
	MaxActive int64 `cfg:"queue.max_active_deliveries,required,min=1,max=100000,reload=next_attempt"`
}

// RetryProfile spaces the attempts of a recipient more widely than
// queue.retry; a shorter interval has no effect.
type RetryProfile struct {
	InitialInterval Duration `cfg:"queue.initial_interval,required,min=1s,max=24h,reload=next_attempt"`
	MaxInterval     Duration `cfg:"queue.max_interval,required,min=1m,max=168h,reload=next_attempt"`
	JitterPercent   int64    `cfg:"queue.jitter_percent,min=0,max=100,default=10,reload=next_attempt"`
}

// TargetOutage controls the pause of a failing endpoint (ARCHITECTURE
// "Target outage control"). Until MX routing (M3.4) an endpoint is a
// route's fixed next hop, so the table holds at most one entry per route.
type TargetOutage struct {
	FailureThreshold int64    `cfg:"smtp.failure_threshold,min=1,max=1000,default=3,reload=restart"`
	Pause            Duration `cfg:"smtp.pause,min=1s,max=24h,default=1m,reload=restart"`
	MaxProbes        int64    `cfg:"smtp.max_probes,min=1,max=100,default=1,reload=restart"`
	MaxTargets       int64    `cfg:"smtp.max_targets,min=1,max=1000000,default=10000,reload=restart"`
}

// DNSProfile is a trusted validating resolver (docs/status.md
// "Configurable DNS resolvers"). UDP and TCP serve only resolvers on
// loopback; any other resolver is reached over TLS.
type DNSProfile struct {
	Servers    []string `cfg:"dns.servers,required,nonempty,max=8,format=ip,reload=restart"`
	Port       int64    `cfg:"dns.port,min=1,max=65535,reload=restart"`
	Transport  string   `cfg:"dns.transport,enum=udp|tcp|tls,default=tls,reload=restart"`
	ServerName string   `cfg:"dns.server_name,format=hostname,reload=restart"`
	TLSProfile Ref      `cfg:"dns.tls_profile_ref,ref=tls_profiles,reload=restart"`
	// DNSSEC says who validates: the servers, whose AD bit counts, or this
	// process itself (local_validator, M12.3) from the root's trust anchors
	// or those of TrustAnchorFile, DS records in zone file form.
	DNSSEC          string   `cfg:"dns.dnssec,enum=trusted_validator|local_validator,default=trusted_validator,reload=restart"`
	TrustAnchorFile string   `cfg:"dns.trust_anchor_file,format=abspath,reload=restart"`
	Attempts        int64    `cfg:"dns.attempts,min=1,max=8,default=2,reload=restart"`
	Timeout         Duration `cfg:"dns.timeout,min=100ms,max=30s,default=5s,reload=restart"`
	// CacheEntries bounds the answers each role keeps in memory for as
	// long as their records allow, at most CacheTTL (M12.3); 0 keeps none.
	CacheEntries int64    `cfg:"dns.cache_entries,min=0,max=10000000,default=10000,reload=restart"`
	CacheTTL     Duration `cfg:"dns.cache_max_ttl,min=1s,max=24h,default=1h,reload=restart"`
}

// TLSRPTOrganization is the delivery side of a reporting organization
// (ARCHITECTURE "Separate TLS-RPT service"): where its batches go and
// how they are bounded. The service side (sender, transports, storage,
// retention, window) belongs to the reporting service (WP-7b).
type TLSRPTOrganization struct {
	// Endpoint is the reporting service, host:port, reached over HTTPS
	// with the client certificate of TLSProfile.
	Endpoint        string   `cfg:"tlsrpt.endpoint,required,format=hostport,reload=restart"`
	TLSProfile      Ref      `cfg:"tlsrpt.tls_profile_ref,required,ref=tls_profiles,reload=restart"`
	BatchInterval   Duration `cfg:"tlsrpt.batch_interval,min=1s,max=1h,default=1m,reload=restart"`
	MaxBatchBytes   int64    `cfg:"tlsrpt.max_batch_bytes,min=4096,max=16777216,default=1048576,reload=restart"`
	MaxEntries      int64    `cfg:"tlsrpt.max_entries,min=1,max=100000,default=1000,reload=restart"`
	MaxPendingBytes int64    `cfg:"tlsrpt.max_pending_bytes,min=65536,max=1073741824,default=67108864,reload=restart"`
	Timeout         Duration `cfg:"tlsrpt.timeout,min=100ms,max=1m,default=5s,reload=restart"`

	// The service side (WP-7b). Sender is the report's contact-info; its
	// domain is the submitter. Sources are the client certificate names
	// allowed to report for the organization.
	Sender  string   `cfg:"tlsrpt.sender,format=address,maxlen=320,reload=restart"`
	Sources []string `cfg:"tlsrpt.sources,max=1024,maxlen=255,reload=restart"`
	// Storage local is a journal in Directory with one owner; postgresql
	// (M12.4) is shared by any number of services.
	Storage        string   `cfg:"tlsrpt.storage,enum=local|postgresql,default=local,reload=restart"`
	StorageProfile Ref      `cfg:"tlsrpt.storage_profile_ref,ref=postgresql_profiles,reload=restart"`
	Directory      string   `cfg:"tlsrpt.directory,format=abspath,reload=restart"`
	Retention      Duration `cfg:"tlsrpt.retention,min=48h,max=8760h,default=168h,reload=restart"`
	RetryWindow    Duration `cfg:"tlsrpt.retry_window,min=1h,max=72h,default=24h,reload=restart"`
	// Transports are the kinds of targets reports go to; empty is https.
	// mailto (M12.4) needs a DKIM key of the sender's domain and
	// tlsrpt.submission of the service.
	Transports   []string `cfg:"tlsrpt.transports,enum=https|mailto,max=2,reload=restart"`
	DKIMSelector string   `cfg:"tlsrpt.dkim_selector,format=hostname,maxlen=63,reload=restart"`
	DKIMKey      Secret   `cfg:"tlsrpt.dkim_key,reload=restart"`
	// Receive takes the reports others send over HTTPS about ReceiveDomains
	// (M12.4) and keeps them in ReceiveDirectory for the retention.
	Receive          bool     `cfg:"tlsrpt.receive_reports,default=false,reload=restart"`
	ReceiveDomains   []string `cfg:"tlsrpt.receive_domains,format=hostname,max=10000,maxlen=253,reload=restart"`
	ReceiveDirectory string   `cfg:"tlsrpt.receive_directory,format=abspath,reload=restart"`
	ReceiveMaxBytes  int64    `cfg:"tlsrpt.receive_max_bytes,min=1048576,max=1099511627776,default=268435456,reload=restart"`
}

// TLSRPTService is the listener and resolver of the reporting service.
type TLSRPTService struct {
	// Listen is host:port of the batch endpoint, HTTPS with the server
	// certificate and client CA of TLSProfile; empty means no service.
	Listen string `cfg:"tlsrpt.listen,format=hostport,reload=restart"`
	// MetricsListen is the service's Prometheus scrape listener (M4.5
	// WP-4).
	MetricsListen string `cfg:"tlsrpt.metrics_listen,format=hostport,reload=restart"`
	TLSProfile    Ref    `cfg:"tlsrpt.tls_profile_ref,ref=tls_profiles,reload=restart"`
	// DNSProfile discovers the report targets (_smtp._tls) and resolves
	// their hosts.
	DNSProfile Ref `cfg:"tlsrpt.dns_profile_ref,ref=dns_profiles,reload=restart"`
	// FollowUp waits after a UTC day ends for late batches before the
	// day's reports are fixed (ARCHITECTURE "Send externally").
	FollowUp Duration `cfg:"tlsrpt.follow_up,min=1s,max=12h,default=1h,reload=restart"`
	// Submission is the mail server that takes the reports for mailto
	// targets, over TLS verified by SubmissionTLS except on loopback.
	Submission    string `cfg:"tlsrpt.submission,format=hostport,reload=restart"`
	SubmissionTLS Ref    `cfg:"tlsrpt.submission_tls_profile_ref,ref=tls_profiles,reload=restart"`
	// ReceiveListen takes foreign reports over HTTPS for the organizations
	// with tlsrpt.receive_reports. It faces the Internet, unlike Listen.
	ReceiveListen string `cfg:"tlsrpt.receive_listen,format=hostport,reload=restart"`
	ReceiveTLS    Ref    `cfg:"tlsrpt.receive_tls_profile_ref,ref=tls_profiles,reload=restart"`
}

// JMAPService is the JMAP submission server: whom it serves, where the messages
// come from and which instance sends them.
type JMAPService struct {
	// Listen is host:port of the server; empty means no service.
	Listen        string `cfg:"jmap.listen,format=hostport,reload=restart"`
	MetricsListen string `cfg:"jmap.metrics_listen,format=hostport,reload=restart"`
	TLSProfile    Ref    `cfg:"jmap.tls_profile_ref,ref=tls_profiles,reload=restart"`
	// TrustedProxies are the peers that start every connection with a PROXY
	// protocol version 2 header. Other peers send none.
	TrustedProxies []string `cfg:"jmap.trusted_proxies,format=cidr,max=64,reload=restart"`
	// PublicURL is the origin the session's URLs name.
	PublicURL string `cfg:"jmap.public_url,format=httpsurl,maxlen=512,reload=restart"`

	Authentication JMAPAuthentication `cfg:"jmap.authentication,reload=restart"`
	Storage        Ref                `cfg:"jmap.storage_profile_ref,ref=postgresql_profiles,reload=restart"`
	MailStore      JMAPMailStore      `cfg:"jmap.mail_store,reload=restart"`
	Handoff        JMAPHandoff        `cfg:"jmap.handoff,reload=restart"`

	// MaxDelay is the longest delay a client may ask for; 0s offers none.
	MaxDelay Duration `cfg:"jmap.max_delayed_send,min=0s,zero,max=744h,default=168h,reload=restart"`
	// Retention is how long an ended submission stays visible.
	Retention Duration   `cfg:"jmap.retention,min=1h,max=8760h,default=168h,reload=restart"`
	Limits    JMAPLimits `cfg:"jmap.limits,reload=restart"`
}

// JMAPAuthentication names the Nauthilus profile that checks the credentials of
// every request and knows the addresses of an account.
type JMAPAuthentication struct {
	Profile Ref      `cfg:"jmap.nauthilus_profile_ref,ref=nauthilus.profiles,reload=restart"`
	Timeout Duration `cfg:"jmap.timeout,min=100ms,max=1m,default=5s,reload=restart"`
	// AddressAttributes hold the addresses a user may send from.
	AddressAttributes []string `cfg:"jmap.address_attributes,maxlen=128,max=16,reload=restart"`
}

// JMAPMailStore is the JMAP server that keeps the messages.
type JMAPMailStore struct {
	SessionURL string   `cfg:"jmap.session_url,format=httpsurl,maxlen=512,reload=restart"`
	TLSProfile Ref      `cfg:"jmap.tls_profile_ref,ref=tls_profiles,reload=restart"`
	Timeout    Duration `cfg:"jmap.timeout,min=1s,max=5m,default=30s,reload=restart"`
}

// JMAPHandoff is the native submission service (jmap.submit) of the instance
// that sends the mail.
type JMAPHandoff struct {
	Endpoint   string   `cfg:"jmap.endpoint,format=hostport,reload=restart"`
	Instance   string   `cfg:"jmap.instance,maxlen=255,reload=restart"`
	TLSProfile Ref      `cfg:"jmap.tls_profile_ref,ref=tls_profiles,reload=restart"`
	Timeout    Duration `cfg:"jmap.timeout,min=1s,max=5m,default=1m,reload=restart"`
}

// JMAPLimits bound the use of the server.
type JMAPLimits struct {
	MaxRecipients   int64 `cfg:"jmap.max_recipients,min=1,max=1000,default=100,reload=restart"`
	MaxMessageBytes int64 `cfg:"jmap.max_message_bytes,min=1024,max=1073741824,default=52428800,reload=restart"`
	Concurrent      int64 `cfg:"jmap.max_concurrent,min=1,max=1024,default=32,reload=restart"`
	PerAccount      int64 `cfg:"jmap.max_concurrent_per_account,min=1,max=64,default=4,reload=restart"`
	EventStreams    int64 `cfg:"jmap.max_event_streams,min=1,max=65536,default=1024,reload=restart"`
	// Pending are submissions the instance has not taken yet, whose content is
	// stored here.
	Pending             int64 `cfg:"jmap.max_pending_per_account,min=1,max=10000,default=100,reload=restart"`
	PendingBytesAccount int64 `cfg:"jmap.max_pending_bytes_per_account,min=1048576,max=1099511627776,default=268435456,reload=restart"`
	PendingBytes        int64 `cfg:"jmap.max_pending_bytes,min=1048576,max=1099511627776,default=4294967296,reload=restart"`
}

// EffectiveAddressAttributes are the attributes with a user's addresses.
func (a JMAPAuthentication) EffectiveAddressAttributes() []string {
	if len(a.AddressAttributes) == 0 {
		return []string{"mail"}
	}

	return a.AddressAttributes
}

// MCPService is the MCP endpoint: the resource server of one OAuth
// protected resource, whose tools are the read operations of the management
// API of its instances.
type MCPService struct {
	// Listen is host:port of the endpoint; empty means no service.
	Listen        string `cfg:"mcp.listen,format=hostport,reload=restart"`
	MetricsListen string `cfg:"mcp.metrics_listen,format=hostport,reload=restart"`
	// TLSProfile makes the listener speak TLS. Without it only
	// TrustedProxies, which end TLS, reach the endpoint.
	TLSProfile Ref `cfg:"mcp.tls_profile_ref,ref=tls_profiles,reload=restart"`
	// TrustedProxies are the peers whose X-Forwarded-For, -Proto and -Host
	// count.
	TrustedProxies []string `cfg:"mcp.trusted_proxies,format=cidr,max=64,reload=restart"`
	// AllowedHosts are the Host values served; empty is the resource's.
	AllowedHosts   []string `cfg:"mcp.allowed_hosts,maxlen=255,max=16,reload=restart"`
	AllowedOrigins []string `cfg:"mcp.allowed_origins,format=httpsurl,max=16,reload=restart"`

	OAuth      MCPOAuth               `cfg:"mcp.oauth,reload=restart"`
	Principals []MCPPrincipal         `cfg:"mcp.principals,max=256,reload=restart"`
	Limits     MCPLimits              `cfg:"mcp.limits,reload=restart"`
	Instances  map[string]MCPInstance `cfg:"mcp.instances,max=64,reload=restart"`
}

// MCPOAuth describes the protected resource (RFC 9728) and how its tokens
// are checked (RFC 7662).
type MCPOAuth struct {
	// Resource is the public URL of the endpoint and the audience of its
	// tokens (RFC 8707); its path is the endpoint's.
	Resource string `cfg:"mcp.resource,format=httpsurl,reload=restart"`
	Issuer   string `cfg:"mcp.issuer,format=httpsurl,reload=restart"`
	// Scopes: a token needs one of them; empty is DefaultMCPScope.
	Scopes []string `cfg:"mcp.scopes,maxlen=128,max=16,reload=restart"`
	// Clients are the OAuth clients whose users' tokens are accepted.
	Clients []string `cfg:"mcp.clients,maxlen=255,max=64,reload=restart"`

	IntrospectionURL string   `cfg:"mcp.introspection_url,format=httpsurl,reload=restart"`
	TLSProfile       Ref      `cfg:"mcp.tls_profile_ref,ref=tls_profiles,reload=restart"`
	ClientID         string   `cfg:"mcp.client_id,maxlen=255,reload=restart"`
	ClientSecret     Secret   `cfg:"mcp.client_secret,reload=restart"`
	Timeout          Duration `cfg:"mcp.timeout,min=100ms,max=30s,default=5s,reload=restart"`

	PrincipalClaim string `cfg:"mcp.principal_claim,maxlen=64,default=sub,reload=restart"`
	GroupsClaim    string `cfg:"mcp.groups_claim,maxlen=64,default=groups,reload=restart"`
}

// DefaultMCPScope grants the tools when mcp.scopes is empty.
const DefaultMCPScope = "switchpost:inspect"

// EffectiveScopes are the scopes of which a token needs one.
func (o MCPOAuth) EffectiveScopes() []string {
	if len(o.Scopes) == 0 {
		return []string{DefaultMCPScope}
	}

	return o.Scopes
}

// MCPPrincipal grants the tools to one person or one group, for Instances
// or, without any, for all.
type MCPPrincipal struct {
	Identity  string   `cfg:"mcp.identity,maxlen=255,reload=restart"`
	Group     string   `cfg:"mcp.group,maxlen=255,reload=restart"`
	Instances []string `cfg:"mcp.instances,maxlen=255,max=64,reload=restart"`
}

// MCPLimits bound the endpoint.
type MCPLimits struct {
	Timeout          Duration `cfg:"mcp.timeout,min=100ms,max=1m,default=15s,reload=restart"`
	Concurrent       int64    `cfg:"mcp.max_concurrent,min=1,max=64,default=8,reload=restart"`
	PerPrincipal     int64    `cfg:"mcp.max_concurrent_per_principal,min=1,max=64,default=2,reload=restart"`
	MaxRequestBytes  int64    `cfg:"mcp.max_request_bytes,min=1024,max=1048576,default=65536,reload=restart"`
	MaxResponseBytes int64    `cfg:"mcp.max_response_bytes,min=4096,max=16777216,default=1048576,reload=restart"`
	FailedAuth       int64    `cfg:"mcp.failed_auth_per_minute,min=1,max=10000,default=30,reload=restart"`
}

// MCPInstance says where the management sockets of an instance are and who
// serves them; -1 is the endpoint's own user.
type MCPInstance struct {
	RuntimeDirectory string `cfg:"mcp.runtime_directory,required,format=abspath,reload=restart"`
	ReceiveUID       int64  `cfg:"mcp.receive_uid,min=-1,max=4294967295,default=-1,reload=restart"`
	CleanupUID       int64  `cfg:"mcp.cleanup_uid,min=-1,max=4294967295,default=-1,reload=restart"`
	QueueUID         int64  `cfg:"mcp.queue_uid,min=-1,max=4294967295,default=-1,reload=restart"`
	DeliverUID       int64  `cfg:"mcp.deliver_uid,min=-1,max=4294967295,default=-1,reload=restart"`
}

// LookupHelper serves Socketmap on a Unix socket. Socket is empty when
// the program is not used.
type LookupHelper struct {
	Socket string `cfg:"lookup.socket,format=abspath,reload=restart"`
	// PeerUIDs may connect; empty allows only the helper's own user.
	PeerUIDs        []int64                   `cfg:"lookup.peer_uids,max=64,reload=restart"`
	MaxQueryBytes   int64                     `cfg:"lookup.max_query_bytes,min=16,max=1048576,default=10000,reload=restart"`
	MaxReplyBytes   int64                     `cfg:"lookup.max_reply_bytes,min=16,max=1048576,default=100000,reload=restart"`
	MaxLengthDigits int64                     `cfg:"lookup.max_length_digits,min=1,max=10,default=10,reload=restart"`
	IdleTimeout     Duration                  `cfg:"lookup.idle_timeout,min=1s,max=1h,default=1m,reload=restart"`
	MaxConnections  int64                     `cfg:"lookup.max_connections,min=1,max=10000,default=64,reload=restart"`
	Providers       map[string]LookupProvider `cfg:"lookup.providers,max=1000,reload=restart"`
}

// LookupProvider is one map of the helper: the Socketmap map name is its
// key. Query is fixed text with the key as its only parameter: $1 for
// PostgreSQL, ? for MySQL and MariaDB, {key} in an LDAP filter or a Redis
// command (M10.5). The non-NULL values of the first column of every row, of
// the LDAP attributes or of the Redis reply form the result, joined by
// commas.
type LookupProvider struct {
	Type string `cfg:"lookup.type,required,enum=postgresql|ldap|mysql|mariadb|redis,reload=restart"`
	// ProfileRef names an entry of the type's profiles; mariadb uses
	// mysql.profiles.
	ProfileRef string `cfg:"lookup.profile_ref,required,maxlen=64,reload=restart"`
	// BaseDN, Scope and Attributes belong to an LDAP map.
	BaseDN     string   `cfg:"lookup.base_dn,maxlen=1024,reload=restart"`
	Scope      string   `cfg:"lookup.scope,enum=sub|one|base,reload=restart"`
	Attributes []string `cfg:"lookup.attributes,max=16,maxlen=128,reload=restart"`
	Query      string   `cfg:"lookup.query,required,maxlen=4096,reload=restart"`
	Timeout    Duration `cfg:"lookup.timeout,min=10ms,max=1m,default=3s,reload=restart"`
	MaxRows    int64    `cfg:"lookup.max_rows,min=1,max=10000,default=100,reload=restart"`
}

// MXLimits bound distinct addresses (failed connections included) and
// SMTP sessions per delivery pass (ARCHITECTURE "MX ordering and
// budgets").
type MXLimits struct {
	MaxAddresses int64 `cfg:"smtp.max_addresses,min=2,max=100,default=10,reload=next_attempt"`
	MaxSessions  int64 `cfg:"smtp.max_sessions,min=2,max=100,default=5,reload=next_attempt"`
}

// Concurrency bounds parallel deliveries.
type Concurrency struct {
	MaxActive       int64 `cfg:"queue.max_active_deliveries,min=1,max=100000,default=200,reload=next_attempt"`
	PerRecipientDom int64 `cfg:"queue.max_per_recipient_domain,min=1,max=100000,default=10,reload=next_attempt"`
	PerNextHop      int64 `cfg:"queue.max_per_next_hop,min=1,max=100000,default=25,reload=next_attempt"`
}

// RoutingDefaults names default routes by destination role.
type RoutingDefaults struct {
	// RelayHost is the route of recipients outside the served domains. An
	// explicit null (M12.1) clears an inherited one and sends them by MX on
	// the route DirectMX; without the field they are refused.
	RelayHost Ref `cfg:"routing.relayhost_ref,nullable,ref=routing.routes,reload=next_transaction"`
	// RelayTransport and MailboxTransport (M12.1) are the routes of served
	// domains without a smtpd.route_ref: of class relay, and of every other
	// class. Neither ever falls back to the relay host or to MX.
	RelayTransport   Ref `cfg:"routing.relay_transport_ref,nullable,ref=routing.routes,reload=next_transaction"`
	MailboxTransport Ref `cfg:"routing.mailbox_transport_ref,nullable,ref=routing.routes,reload=next_transaction"`
}

// DirectMX is the route an explicit null relay host stands for: SMTP to the
// recipient domain's mail exchangers with the defaults of a route.
const DirectMX = "direct-mx"

// RouteGroup spreads recipients over routes by weight (M12.1).
type RouteGroup struct {
	Members []GroupMember `cfg:"smtp.members,required,nonempty,max=64,reload=next_attempt"`
}

// GroupMember is one route of a group with its share of the recipients.
type GroupMember struct {
	RouteRef Ref   `cfg:"smtp.route_ref,required,ref=routing.routes,reload=parent"`
	Weight   int64 `cfg:"smtp.weight,required,min=1,max=1000000,reload=parent"`
}

// SenderRoute chooses the route of an external recipient no
// smtp.route_selection entry decided, by the effective envelope sender: the
// null sender, a sender domain, a map, or every sender. The first match
// wins and names a route or a group.
type SenderRoute struct {
	EmptySender  bool   `cfg:"smtp.empty_envelope_sender,reload=parent"`
	SenderDomain string `cfg:"smtp.sender_domain,format=hostname,reload=parent"`
	// SenderMap names a lookup.maps entry asked with the sender's address,
	// then with @domain; a hit names a route. Routes are those a map behind
	// a lookup connection may name.
	SenderMap string   `cfg:"smtp.sender_map_ref,maxlen=64,reload=parent"`
	Routes    []string `cfg:"smtp.route_allowlist_ref,maxlen=64,max=256,reload=parent"`
	RouteRef  Ref      `cfg:"smtp.route_ref,ref=routing.routes,reload=parent"`
	GroupRef  string   `cfg:"smtp.route_group_ref,maxlen=64,reload=parent"`
}

// DKIM2Daemon is dkim2.daemon: the loopback endpoint of the pinned
// dkim2d (v0.5.0, draft -11), the tenant and the route capabilities.
// Deliver signs mail an authenticated account submitted before it
// leaves (ARCHITECTURE "DKIM2 adapter qualification").
type DKIM2Daemon struct {
	Enabled bool `cfg:"dkim2.enabled,default=false,reload=restart"`
	// Endpoint is the daemon's loopback listener over http, or over https
	// its private-network listener, whose certificate TLSProfile's CA must
	// verify for ServerName (M12.5).
	Endpoint   string   `cfg:"dkim2.endpoint,maxlen=64,reload=restart"`
	TLSProfile Ref      `cfg:"dkim2.tls_profile_ref,ref=tls_profiles,reload=restart"`
	ServerName string   `cfg:"dkim2.server_name,format=hostname,maxlen=253,reload=restart"`
	Timeout    Duration `cfg:"dkim2.timeout,min=100ms,max=30s,default=3s,reload=restart"`
	// MessageBytes is the largest copy deliver signs: the daemon's
	// server.message_bytes (default 32 MiB, at most 128 MiB). A larger
	// submitted message fails without being read.
	MessageBytes int64 `cfg:"dkim2.message_bytes,min=1,max=134217728,default=33554432,reload=restart"`
	// WorkingSetBytes bounds what deliver holds for signing at once:
	// four times each copy's length, from the read to the attempt's end.
	// An attempt waits for room.
	WorkingSetBytes int64 `cfg:"dkim2.working_set_bytes,min=1048576,max=68719476736,default=536870912,reload=restart"`
	// Tenant is the daemon's administrative tenant for every request.
	Tenant string `cfg:"dkim2.tenant,maxlen=128,reload=restart"`
	// Sign enables originator signing with SignCapability, a protected
	// file of exactly 32 random bytes.
	Sign           bool   `cfg:"dkim2.sign,default=false,reload=restart"`
	SignCapability Secret `cfg:"dkim2.sign_capability,reload=restart"`
	// NullSenderAccounts are the accounts whose mail with the null
	// reverse-path, such as a mailbox server's automatic replies, is signed
	// for the domain of its From field (M12.5). They may write any author.
	NullSenderAccounts []string `cfg:"dkim2.null_sender_accounts,max=64,maxlen=320,reload=restart"`
	// Verify has receive process every message no account submitted
	// through the daemon before anything changes it, with
	// ProcessCapability, a protected file of 32 random bytes (M3.5
	// WP-7c3). AuthservID names the Authentication-Results authority;
	// empty is core.hostname.
	Verify            bool   `cfg:"dkim2.verify,default=false,reload=restart"`
	ProcessCapability Secret `cfg:"dkim2.process_capability,reload=restart"`
	AuthservID        string `cfg:"dkim2.authserv_id,format=hostname,maxlen=253,reload=restart"`
	// SignReports has deliver sign the failure, delay and expansion
	// reports SwitchPost generates with DSNCapability, the daemon's
	// SwitchPost DSN capability in its own protected file (M3.5
	// WP-7c4a).
	SignReports   bool   `cfg:"dkim2.sign_reports,default=false,reload=restart"`
	DSNCapability Secret `cfg:"dkim2.dsn_capability,reload=restart"`
	// Forward has deliver revise a one-to-one forwarded copy of mail
	// nobody submitted with ReviseCapability, the daemon's revise
	// capability; the copy leaves with ForwardReturn, a local part, at
	// the received recipient's domain (M3.5 WP-7c4b).
	Forward          bool   `cfg:"dkim2.forward,default=false,reload=restart"`
	ReviseCapability Secret `cfg:"dkim2.revise_capability,reload=restart"`
	ForwardReturn    string `cfg:"dkim2.forward_return,maxlen=64,reload=restart"`
	// BatchReviseCapability, the daemon's batch revise capability, has
	// deliver revise a fan-out's forwarded copies together (M3.5
	// WP-7c4c); without it they leave unrevised.
	BatchReviseCapability Secret `cfg:"dkim2.batch_revise_capability,reload=restart"`
}

// RejectPolicy sets the disposition of one configurable reason. Reasons
// whose check this build does not have are documented but refused.
type RejectPolicy struct {
	ReplyKey    string `cfg:"smtpd.reply_key,required,enum=rcpt.unknown|rcpt.relay_denied|connect.unknown_client|helo.unknown_domain|mail.unknown_domain|rcpt.unknown_domain|rcpt.unknown_relay_recipient|rcpt.unknown_virtual_alias|rcpt.unknown_virtual_mailbox|connect.dnsbl_listed,reload=next_transaction"`
	Disposition string `cfg:"smtpd.disposition,required,enum=temporary|permanent,reload=next_transaction"`
}

// RejectFooter is the footer of one eligible catalog key, or of every
// eligible key without an exact entry ("*").
type RejectFooter struct {
	ReplyKey string `cfg:"smtpd.reply_key,required,enum=*|connect.denied|connect.deferred|hello.denied|hello.deferred|mail.sender_denied|mail.sender_deferred|rcpt.unknown|rcpt.unknown_relay_recipient|rcpt.unknown_virtual_alias|rcpt.unknown_virtual_mailbox|connect.dnsbl_listed|rcpt.relay_denied|rcpt.relay_deferred|rcpt.denied|rcpt.deferred|rcpt.lookup_unavailable|rcpt.no_route|rcpt.unknown_domain|helo.unknown_domain|connect.unknown_client|mail.unknown_domain|data.denied|data.deferred|message.denied|message.deferred|header.denied|header.deferred,reload=next_transaction"`
	Text     string `cfg:"smtpd.text,required,maxlen=400,reload=next_transaction"`
}

// RelayRule permits, rejects or defers a recipient. Relay rules always
// enforce: observation would accept mail the relay check refuses.
type RelayRule struct {
	When   RelayCondition `cfg:"smtpd.when,reload=next_transaction"`
	Action string         `cfg:"smtpd.action,enum=permit|reject|defer,reload=next_transaction"`
	Mode   string         `cfg:"smtpd.mode,enum=enforce,default=enforce,reload=next_transaction"`
	// LuaRef names an inbound.relay binding instead of an action; its
	// mode is the binding's.
	LuaRef string `cfg:"smtpd.lua_ref,maxlen=255,reload=next_transaction"`
}

// RelayCondition is a conjunction; an absent field does not constrain.
type RelayCondition struct {
	Listeners []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=next_transaction"`
	// Authenticated true requires a login in the session.
	Authenticated bool `cfg:"smtpd.authenticated,default=false,reload=next_transaction"`
	// Destinations: final is a served domain. Recipients elsewhere are
	// external and match only rules without this field.
	// relay is one whose smtpd.recipient_class says so (M10.2).
	Destinations []string `cfg:"smtpd.destination_in,enum=final|relay,max=2,reload=next_transaction"`
	// CertVerified needs a client certificate this server verified in the
	// TLS handshake. It proves an identity and names nobody: a permit still
	// says who may relay.
	CertVerified bool     `cfg:"smtpd.tls_client_cert_verified,default=false,reload=next_transaction"`
	ClientIPs    []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=next_transaction"`
	// ClientCerts (M5) are SHA-256 fingerprints of client certificates,
	// like Postfix relay_clientcerts with permit_tls_clientcerts.
	ClientCerts []string `cfg:"smtpd.tls_client_fingerprint_in,format=sha256,max=1000,reload=next_transaction"`
	// Partner is the identity the listener's smtpd.identity_map_ref gave the
	// client's verified certificate (M10.4).
	Partner string `cfg:"smtpd.partner,maxlen=64,reload=next_transaction"`
}

// MailFromRule is a static rule with an action, or a built-in check
// selected by Use.
type MailFromRule struct {
	ID string `cfg:"smtpd.id,maxlen=64,reload=next_transaction"`
	// Mode observe logs the intended result and continues.
	Mode   string        `cfg:"smtpd.mode,enum=enforce|observe,default=enforce,reload=next_transaction"`
	When   MailCondition `cfg:"smtpd.when,reload=next_transaction"`
	Action string        `cfg:"smtpd.action,enum=permit|reject|defer|hold,reload=next_transaction"`
	// Use sender_login requires a map entry for the envelope sender that
	// lists the session's account.
	// Use access_map looks up the sender address, then its domain.
	// Use unknown_sender_domain (M5) refuses a sender whose domain is
	// not served here and has no MX and no address in DNS, or a Null MX.
	// Use unlisted_sender (M5.3) refuses a sender at a served domain that
	// is neither an alias nor in the domain's recipients map, like
	// Postfix reject_unlisted_sender.
	Use    string `cfg:"smtpd.use,enum=sender_login|access_map|unknown_sender_domain|unlisted_sender,reload=next_transaction"`
	MapRef string `cfg:"smtpd.map_ref,maxlen=255,reload=next_transaction"`
	// LuaRef names an inbound.mail_from binding instead of an action or
	// a check.
	LuaRef string `cfg:"smtpd.lua_ref,maxlen=255,reload=next_transaction"`
	// HookRef names an MTA Hooks registration for the mail stage (M3.3).
	HookRef string `cfg:"smtpd.mta_hook_ref,maxlen=255,reload=next_transaction"`
	// PolicyServiceRef and NauthilusRef ask a policy about the sender the
	// client named (M10.4), with the overrides and the error policy of the
	// other stages.
	PolicyServiceRef string          `cfg:"smtpd.policy_service_ref,maxlen=255,reload=next_transaction"`
	NauthilusRef     string          `cfg:"smtpd.nauthilus_ref,maxlen=255,reload=next_transaction"`
	Overrides        PolicyOverrides `cfg:"smtpd.overrides,reload=next_transaction"`
	OnError          string          `cfg:"smtpd.on_error,enum=defer|continue,reload=next_transaction"`
}

// BccRule is one automatic copy rule: a fixed target (source always) or a
// map lookup of the sender or of each accepted recipient, bound to one
// route and an explicit destination allowlist.
type BccRule struct {
	ID             string   `cfg:"bcc.id,required,maxlen=64,reload=next_transaction"`
	Source         string   `cfg:"bcc.source,required,enum=always|sender|recipient,reload=next_transaction"`
	Key            string   `cfg:"bcc.key,enum=canonical|original,default=canonical,reload=next_transaction"`
	Target         string   `cfg:"bcc.target,maxlen=256,reload=next_transaction"`
	MapRef         string   `cfg:"bcc.map_ref,maxlen=255,reload=next_transaction"`
	AllowedDomains []string `cfg:"bcc.allowed_domains,required,format=hostname,max=256,reload=next_transaction"`
	Route          Ref      `cfg:"bcc.route_ref,required,ref=routing.routes,reload=next_transaction"`
	// Archive marks the archive profile (M4.3 WP-2): a recipient rule
	// keys on the original recipient, a sender rule on the effective
	// sender, and the route serves archive copies only.
	Archive bool `cfg:"bcc.archive,reload=next_transaction"`
}

// StageRule is a rule of a stage list: a condition and either a static
// action or an external entry with its overrides.
type StageRule struct {
	ID               string          `cfg:"smtpd.id,maxlen=64,reload=parent"`
	Mode             string          `cfg:"smtpd.mode,enum=enforce|observe,default=enforce,reload=parent"`
	When             StageCondition  `cfg:"smtpd.when,reload=parent"`
	Action           string          `cfg:"smtpd.action,enum=permit|reject|defer|hold,reload=parent"`
	PolicyServiceRef string          `cfg:"smtpd.policy_service_ref,maxlen=255,reload=parent"`
	NauthilusRef     string          `cfg:"smtpd.nauthilus_ref,maxlen=255,reload=parent"`
	MilterRef        string          `cfg:"smtpd.milter_ref,maxlen=255,reload=parent"`
	HookRef          string          `cfg:"smtpd.mta_hook_ref,maxlen=255,reload=parent"`
	Overrides        PolicyOverrides `cfg:"smtpd.overrides,reload=parent"`
	// OnError maps a failed external entry: defer, or continue for an
	// entry whose failure the operator accepts.
	OnError string `cfg:"smtpd.on_error,enum=defer|continue,reload=parent"`
	LuaRef  string `cfg:"smtpd.lua_ref,maxlen=255,reload=parent"`
}

// HoldArea are the limits of messages held at acceptance and the thresholds
// that warn of the area. Nothing in it releases or discards mail.
type HoldArea struct {
	MaxMessages     int64    `cfg:"queue.max_messages,min=0,max=1000000000,default=10000,reload=parent"`
	MaxBytes        int64    `cfg:"queue.max_bytes,min=0,max=1125899906842624,default=10737418240,reload=parent"`
	WarningPercent  int64    `cfg:"queue.warning_percent,min=1,max=100,default=80,reload=parent"`
	CriticalPercent int64    `cfg:"queue.critical_percent,min=1,max=100,default=95,reload=parent"`
	WarningAge      Duration `cfg:"queue.warning_age,min=1m,max=8760h,default=24h,reload=parent"`
	RepeatInterval  Duration `cfg:"queue.repeat_interval,min=1m,max=168h,default=1h,reload=parent"`
	NotifyInterval  Duration `cfg:"queue.notify_interval,min=10m,max=168h,default=1h,reload=parent"`
}

// FilterSource is a filter with a right over the whole message.
type FilterSource struct {
	MilterRef string `cfg:"smtpd.milter_ref,required,maxlen=255,reload=parent"`
	// Stage is where the filter may use it; a Milter quarantines at the end
	// of the message only.
	Stage string `cfg:"smtpd.stage,enum=inbound.end_of_message,default=inbound.end_of_message,reload=parent"`
}

// Signing is an instance's classic DKIM signing (RFC 6376) and ARC sealing (RFC
// 8617), done by cleanup when it seals a message for the queue.
type Signing struct {
	// Domains are the author domains signed for, by the exact domain of the
	// From field.
	Domains map[string]SigningDomain `cfg:"cleanup.domains,max=1000,reload=next_transaction"`
	// ClientIPs are hosts whose mail is signed without a login.
	ClientIPs []string `cfg:"cleanup.client_ip_in,format=cidr,max=64,reload=next_transaction"`
	// ARCDomain is the domain of Domains whose first key seals; empty seals
	// nothing.
	ARCDomain string `cfg:"cleanup.arc_domain,format=hostname,reload=next_transaction"`
}

// SigningDomain holds a domain's keys: every one signs, so an RSA and an Ed25519
// key may stand beside each other (RFC 8463).
type SigningDomain struct {
	Keys []SigningKey `cfg:"cleanup.keys,required,nonempty,max=4,reload=next_transaction"`
}

// SigningKey is a selector and its private key in PEM form.
type SigningKey struct {
	Selector   string `cfg:"cleanup.dkim_selector,required,format=hostname,maxlen=63,reload=next_transaction"`
	PrivateKey Secret `cfg:"cleanup.private_key,required,reload=next_transaction"`
}

// FindingSource is a filter whose SPF, DKIM, DMARC and ARC results rules may use
// (M17.4). It reports them in an Authentication-Results field under
// smtpd.authserv_id that it adds at the end of the message.
type FindingSource struct {
	MilterRef string `cfg:"smtpd.milter_ref,required,maxlen=255,reload=parent"`
	// Checks are the methods taken from it; none takes all four.
	Checks []string `cfg:"smtpd.checks,enum=spf|dkim|dmarc|arc,max=4,reload=parent"`
}

// FindingCondition matches a check's result; unknown is one without a finding.
type FindingCondition struct {
	Check   string   `cfg:"smtpd.check,required,enum=spf|dkim|dmarc|arc,reload=parent"`
	Results []string `cfg:"smtpd.result_in,required,nonempty,enum=pass|fail|softfail|neutral|none|policy|temperror|permerror|unknown,max=9,reload=parent"`
}

// MilterFilter is one milter.filters entry. The protocol does not
// authenticate the peer, so the endpoint is a Unix socket or loopback
// TCP. Each change right is off unless granted.
type MilterFilter struct {
	Endpoint string `cfg:"milter.endpoint,required,maxlen=4096,reload=next_transaction"`
	// Network "private" also allows a TCP endpoint on a private network:
	// a private IP literal or a host name whose addresses are loopback or
	// private, checked at every connection.
	Network     string            `cfg:"milter.network,enum=loopback|private,default=loopback,reload=next_transaction"`
	Protocol    int64             `cfg:"milter.protocol,min=6,max=6,default=6,reload=next_transaction"`
	Macros      MilterMacros      `cfg:"milter.macros,reload=next_transaction"`
	Permissions MilterPermissions `cfg:"milter.permissions,reload=next_transaction"`
	Timeouts    MilterTimeouts    `cfg:"milter.timeouts,reload=next_transaction"`
}

// MilterMacros add macros per event to the standard set.
type MilterMacros struct {
	Connect      map[string]MilterMacro `cfg:"milter.connect,max=32,reload=next_transaction"`
	Helo         map[string]MilterMacro `cfg:"milter.helo,max=32,reload=next_transaction"`
	Mail         map[string]MilterMacro `cfg:"milter.mail,max=32,reload=next_transaction"`
	Rcpt         map[string]MilterMacro `cfg:"milter.rcpt,max=32,reload=next_transaction"`
	Data         map[string]MilterMacro `cfg:"milter.data,max=32,reload=next_transaction"`
	EndOfHeaders map[string]MilterMacro `cfg:"milter.end_of_headers,max=32,reload=next_transaction"`
	EndOfMessage map[string]MilterMacro `cfg:"milter.end_of_message,max=32,reload=next_transaction"`
}

// MilterMacro is an approved context field or a fixed value; secrets,
// passwords and tokens are no context field.
type MilterMacro struct {
	From  string `cfg:"milter.from,enum=session.id|listener.name|instance.name|client.address|helo.name|auth.account|auth.mechanism|message.id,reload=next_transaction"`
	Value string `cfg:"milter.value,maxlen=255,reload=next_transaction"`
}

// MilterPermissions are the five change rights. ChangeSender sets the
// outbound sender, ChangeRecipients adds recipients (M3.4 WP-9c) and
// removes them (M13.2).
type MilterPermissions struct {
	AddHeaders       bool `cfg:"milter.add_headers,reload=next_transaction"`
	ChangeHeaders    bool `cfg:"milter.change_headers,reload=next_transaction"`
	ChangeBody       bool `cfg:"milter.change_body,reload=next_transaction"`
	ChangeSender     bool `cfg:"milter.change_sender,reload=next_transaction"`
	ChangeRecipients bool `cfg:"milter.change_recipients,reload=next_transaction"`
}

// MilterTimeouts bound dialling and negotiation, each event with its
// reply, and the end of message with all replies.
// The 30 s stage budget caps every deadline, so none may be longer.
type MilterTimeouts struct {
	Connect      Duration `cfg:"milter.connect,min=10ms,max=30s,default=2s,reload=next_transaction"`
	Command      Duration `cfg:"milter.command,min=10ms,max=30s,default=5s,reload=next_transaction"`
	EndOfMessage Duration `cfg:"milter.end_of_message,min=10ms,max=30s,default=30s,reload=next_transaction"`
}

// HookRegistration is one hooks.registrations entry: the registration
// SwitchPost makes with one scanner (draft-degennaro-mta-hooks-03 §4).
// Exactly one of the registration and discovery URLs is set.
type HookRegistration struct {
	Label           string   `cfg:"hooks.label,maxlen=64,reload=next_transaction"`
	RegistrationURL string   `cfg:"hooks.registration_url,maxlen=4096,reload=next_transaction"`
	DiscoveryURL    string   `cfg:"hooks.discovery_url,maxlen=4096,reload=next_transaction"`
	Origins         []string `cfg:"hooks.origins,format=httpsurl,max=16,reload=next_transaction"`
	TLSProfile      Ref      `cfg:"hooks.tls_profile_ref,ref=tls_profiles,reload=next_transaction"`
	Bearer          Secret   `cfg:"hooks.bearer,reload=next_transaction"`
	// LoopbackPlaintext permits http:// to a loopback address (§7.1).
	LoopbackPlaintext bool     `cfg:"hooks.loopback_plaintext,default=false,reload=next_transaction"`
	Timeout           Duration `cfg:"hooks.timeout,min=100ms,max=30s,default=3s,reload=next_transaction"`
	TTL               Duration `cfg:"hooks.registration_ttl,min=1m,max=720h,default=1h,reload=next_transaction"`
	RenewBefore       Duration `cfg:"hooks.renew_before,min=1s,max=24h,default=5m,reload=next_transaction"`
	MaxReplyBytes     int64    `cfg:"hooks.max_reply_bytes,min=1024,max=16777216,default=65536,reload=next_transaction"`
	MaxRetries        int64    `cfg:"hooks.max_retries,min=0,max=5,default=1,reload=next_transaction"`
	RetryInterval     Duration `cfg:"hooks.retry_interval,min=10ms,max=10s,default=200ms,reload=next_transaction"`
	// Serialization of hook requests and replies (§2.2); auto takes CBOR
	// where the discovery document offers it.
	Serialization string `cfg:"hooks.serialization,enum=json|cbor|auto,default=json,reload=next_transaction"`
	// HTTP3 speaks HTTP/3 only (§7.1); otherwise HTTP/2 or HTTP/1.1.
	HTTP3 bool `cfg:"hooks.http3,default=false,reload=next_transaction"`
	// MaxMessageBytes is the largest message whose content a scanner gets; a
	// larger one is a failure of the scanner. WorkingSetBytes bounds the
	// memory of all such requests, six times their messages.
	MaxMessageBytes int64 `cfg:"hooks.max_message_bytes,min=1024,max=1073741824,default=26214400,reload=next_transaction"`
	WorkingSetBytes int64 `cfg:"hooks.working_set_bytes,min=1048576,max=1099511627776,default=536870912,reload=next_transaction"`
	// MaxFailures consecutive failed invocations pause the scanner for
	// PauseAfter (§7.3); 0 never pauses it.
	MaxFailures   int64     `cfg:"hooks.max_failures,min=0,max=1000,default=5,reload=next_transaction"`
	PauseAfter    Duration  `cfg:"hooks.failure_pause,min=1s,max=1h,default=30s,reload=next_transaction"`
	Subscriptions []HookSub `cfg:"hooks.subscriptions,required,max=16,reload=next_transaction"`
}

// RouteChoice is one smtp.route_selection entry: a static transport map,
// a condition with a route, or an outbound hook registration whose route
// grant may name a route. A Lua selector is owed by M4.4.
type RouteChoice struct {
	Use    string `cfg:"smtp.use,enum=transport_map,reload=next_attempt"`
	MapRef string `cfg:"smtp.map_ref,maxlen=64,reload=next_attempt"`
	// LookupKey searches a transport map by the recipient (the default)
	// or by the envelope sender, as Postfix
	// sender_dependent_default_transport_maps does (M5).
	LookupKey string `cfg:"smtp.lookup_key,enum=recipient|sender,reload=next_attempt"`
	// Routes are the routes a transport map behind a lookup connection
	// may name (M5); a result outside them defers the recipient.
	Routes   []string  `cfg:"smtp.route_allowlist_ref,maxlen=64,max=256,reload=next_attempt"`
	When     RouteWhen `cfg:"smtp.when,reload=next_attempt"`
	RouteRef Ref       `cfg:"smtp.route_ref,ref=routing.routes,reload=next_attempt"`
	HookRef  string    `cfg:"smtp.mta_hook_ref,maxlen=255,reload=next_attempt"`
	LuaRef   string    `cfg:"smtp.lua_ref,maxlen=255,reload=next_attempt"`
	// FinalRecipients applies a transport map or condition also to
	// recipients on a final delivery route, which it may move to another
	// final route only, as Postfix transport_maps apply to every
	// recipient (M5.3).
	FinalRecipients bool `cfg:"smtp.final_recipients,reload=next_attempt"`
}

// RouteWhen holds the predicates of a condition; all set must match the
// effective envelope sender and recipient.
type RouteWhen struct {
	EnvelopeSender  string `cfg:"smtp.envelope_sender,maxlen=320,reload=next_attempt"`
	RecipientDomain string `cfg:"smtp.recipient_domain,format=hostname,reload=next_attempt"`
}

// HookSub is one requested subscription (§4.1).
type HookSub struct {
	Stages     []string    `cfg:"hooks.stages,required,enum=connect|ehlo|mail|rcpt|data|route|transmit|delivery|dsn,max=9,reload=next_transaction"`
	Filter     HookFilter  `cfg:"hooks.filter,reload=next_transaction"`
	Properties []string    `cfg:"hooks.properties,maxlen=255,max=32,reload=next_transaction"`
	Grants     []HookGrant `cfg:"hooks.grants,max=32,reload=next_transaction"`
	OnFailure  string      `cfg:"hooks.on_failure,enum=continue|tempfail,default=tempfail,reload=next_transaction"`
}

// HookCondition is one FilterCondition (§4.1.1); every field set must match,
// and none matches everything. The Email conditions of RFC 8621 §4.4.1 need
// the message, so they are false before the end of DATA.
type HookCondition struct {
	EnvelopeFrom  string `cfg:"hooks.envelope_from,maxlen=255,reload=next_transaction"`
	EnvelopeTo    string `cfg:"hooks.envelope_to,maxlen=255,reload=next_transaction"`
	ClientIP      string `cfg:"hooks.client_ip,format=cidr,reload=next_transaction"`
	ServerPort    int64  `cfg:"hooks.server_port,min=0,max=65535,default=0,reload=next_transaction"`
	TLS           string `cfg:"hooks.tls,enum=required|absent,reload=next_transaction"`
	Authenticated string `cfg:"hooks.authenticated,enum=required|absent,reload=next_transaction"`
	AuthLogin     string `cfg:"hooks.auth_login,maxlen=255,reload=next_transaction"`
	MinSize       int64  `cfg:"hooks.min_size,min=0,max=1073741824,default=0,reload=next_transaction"`
	MaxSize       int64  `cfg:"hooks.max_size,min=0,max=1073741824,default=0,reload=next_transaction"`
	HasAttachment string `cfg:"hooks.has_attachment,enum=required|absent,reload=next_transaction"`
	Text          string `cfg:"hooks.text,maxlen=255,reload=next_transaction"`
	From          string `cfg:"hooks.from,maxlen=255,reload=next_transaction"`
	To            string `cfg:"hooks.to,maxlen=255,reload=next_transaction"`
	Cc            string `cfg:"hooks.cc,maxlen=255,reload=next_transaction"`
	Bcc           string `cfg:"hooks.bcc,maxlen=255,reload=next_transaction"`
	Subject       string `cfg:"hooks.subject,maxlen=255,reload=next_transaction"`
	Body          string `cfg:"hooks.body,maxlen=255,reload=next_transaction"`
	// Header is a field name and, optionally, text its value contains.
	Header []string `cfg:"hooks.header,maxlen=255,max=2,reload=next_transaction"`
}

// HookFilter is a condition, or an operator over filters (RFC 8620 §5.5). The
// nesting is bounded: three operators express every combination.
type HookFilter struct {
	HookCondition

	Operator   string            `cfg:"hooks.operator,enum=and|or|not,reload=next_transaction"`
	Conditions []HookFilterGroup `cfg:"hooks.conditions,max=32,reload=next_transaction"`
}

// HookFilterGroup is a filter below one operator.
type HookFilterGroup struct {
	HookCondition

	Operator   string            `cfg:"hooks.operator,enum=and|or|not,reload=next_transaction"`
	Conditions []HookFilterInner `cfg:"hooks.conditions,max=32,reload=next_transaction"`
}

// HookFilterInner is a filter below two operators.
type HookFilterInner struct {
	HookCondition

	Operator   string          `cfg:"hooks.operator,enum=and|or|not,reload=next_transaction"`
	Conditions []HookCondition `cfg:"hooks.conditions,max=32,reload=next_transaction"`
}

// HookGrant is one requested grant (§4.1.2); Max -1 sets no maximum.
type HookGrant struct {
	Path   string   `cfg:"hooks.path,required,maxlen=255,reload=next_transaction"`
	Values []string `cfg:"hooks.values,maxlen=255,max=64,reload=next_transaction"`
	Max    int64    `cfg:"hooks.max,min=-1,max=1073741824,default=-1,reload=next_transaction"`
	Relax  bool     `cfg:"hooks.relax,default=false,reload=next_transaction"`
}

// PolicyService is one policy.services entry. The protocol does not
// authenticate the peer, so the endpoint is a Unix socket or loopback
// TCP, like a Socketmap connection.
type PolicyService struct {
	Endpoint string `cfg:"policy.endpoint,required,maxlen=4096,reload=next_transaction"`
	// Network: as milter.network.
	Network        string   `cfg:"policy.network,enum=loopback|private,default=loopback,reload=next_transaction"`
	Timeout        Duration `cfg:"policy.timeout,min=10ms,max=30s,default=2s,reload=next_transaction"`
	ConnectTimeout Duration `cfg:"policy.connect_timeout,min=10ms,max=30s,default=1s,reload=next_transaction"`
	IdleTimeout    Duration `cfg:"policy.idle_timeout,min=1s,max=1h,default=10s,reload=next_transaction"`
	MaxAge         Duration `cfg:"policy.max_connection_age,min=1s,max=24h,default=100s,reload=next_transaction"`
	MaxReplyBytes  int64    `cfg:"policy.max_reply_bytes,min=64,max=65536,default=4096,reload=next_transaction"`
	// Context is sent as policy_context, so one server can tell its
	// callers apart.
	Context string `cfg:"policy.context,maxlen=255,reload=next_transaction"`
}

// PolicyOverrides maps Policy Service responses to other stage results
// (ARCHITECTURE "Regular RCPT rule chain"); an absent key keeps the
// adapter default: OK permit, DUNNO continue, REJECT reject, DEFER defer,
// DEFER_IF_PERMIT and DEFER_IF_REJECT their conditional defer.
type PolicyOverrides struct {
	OK            string `cfg:"smtpd.ok,enum=permit|continue|reject|defer,reload=parent"`
	Dunno         string `cfg:"smtpd.dunno,enum=permit|continue|reject|defer,reload=parent"`
	Reject        string `cfg:"smtpd.reject,enum=permit|continue|reject|defer,reload=parent"`
	Defer         string `cfg:"smtpd.defer,enum=permit|continue|reject|defer,reload=parent"`
	DeferIfPermit string `cfg:"smtpd.defer_if_permit,enum=continue|defer,reload=parent"`
	DeferIfReject string `cfg:"smtpd.defer_if_reject,enum=continue|defer,reload=parent"`
	// Prepend maps PREPEND; the header is dropped (no stage edits
	// headers yet), and without this override the result defers.
	Prepend string `cfg:"smtpd.prepend,enum=permit|continue|reject|defer,reload=parent"`
	// Nauthilus effects; defaults PERMIT and NOT_APPLICABLE continue,
	// DENY reject. INDETERMINATE and any failure always defer.
	Permit        string `cfg:"smtpd.permit,enum=permit|continue,reload=parent"`
	Deny          string `cfg:"smtpd.deny,enum=reject|defer,reload=parent"`
	NotApplicable string `cfg:"smtpd.not_applicable,enum=permit|continue|reject|defer,reload=parent"`
}

// policyServiceSet and nauthilusSet report which family of keys is used.
func (o PolicyOverrides) policyServiceSet() bool {
	return o.OK != "" || o.Dunno != "" || o.Reject != "" || o.Defer != "" || o.DeferIfPermit != "" || o.DeferIfReject != "" || o.Prepend != ""
}

func (o PolicyOverrides) nauthilusSet() bool {
	return o.Permit != "" || o.Deny != "" || o.NotApplicable != ""
}

// IsSet reports whether any override is given.
func (o PolicyOverrides) IsSet() bool { return o != PolicyOverrides{} }

// StageCondition selects sessions and transactions for a stage rule;
// every given part must match. A condition a stage cannot know, such as
// the sender at connect, is refused at load.
type StageCondition struct {
	Listeners []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=parent"`
	// PeerIPs is the connecting address (smtpd.peer_ip_in); ClientIPs
	// the same address for the later stages (smtpd.client_ip_in).
	PeerIPs   []string `cfg:"smtpd.peer_ip_in,set=network,format=cidr,max=256,reload=parent"`
	ClientIPs []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=parent"`
	// ClientIPsNot (M5) excludes clients in these CIDR prefixes, like a
	// Postfix smtpd_milter_maps DISABLE entry.
	ClientIPsNot  []string `cfg:"smtpd.client_ip_not_in,set=network,format=cidr,max=256,reload=parent"`
	HeloNameKind  string   `cfg:"smtpd.helo_name_kind,enum=single_label|address_literal,reload=parent"`
	HeloNames     []string `cfg:"smtpd.helo_name_in,set=string,maxlen=255,max=256,reload=parent"`
	Authenticated bool     `cfg:"smtpd.authenticated,default=false,reload=parent"`
	SenderIsNull  bool     `cfg:"smtpd.sender_is_null,default=false,reload=parent"`
	// AcceptedRcptGT matches more than this many accepted RCPTs; -1
	// (the default) never applies.
	AcceptedRcptGT int64 `cfg:"smtpd.accepted_rcpt_count_gt,min=-1,max=100000,default=-1,reload=parent"`
	// Origins and MessageKinds (M10.2) apply at the end of the message:
	// what this listener receives is external whatever it says, and the
	// kind comes from the message's own top-level type, which proves
	// nothing.
	Origins      []string `cfg:"smtpd.origin_in,enum=external|system,max=2,reload=parent"`
	MessageKinds []string `cfg:"smtpd.message_kind_in,enum=message|dsn,max=2,reload=parent"`
	// Findings (M17.4) are results of smtpd.finding_sources, all of which must
	// match, at the end of the message.
	Findings []FindingCondition `cfg:"smtpd.findings,max=4,reload=parent"`
}

// HeaderRule is an end_of_headers rule: a static condition with an action,
// header_sender_login, which checks each From mailbox and the Sender
// mailbox against the session's account, or an access map asked with one of
// them.
type HeaderRule struct {
	ID     string          `cfg:"smtpd.id,maxlen=64,reload=next_transaction"`
	Mode   string          `cfg:"smtpd.mode,enum=enforce|observe,default=enforce,reload=next_transaction"`
	When   HeaderCondition `cfg:"smtpd.when,reload=next_transaction"`
	Action string          `cfg:"smtpd.action,enum=permit|reject|defer|hold,reload=next_transaction"`
	Use    string          `cfg:"smtpd.use,enum=header_sender_login|access_map,reload=next_transaction"`
	MapRef string          `cfg:"smtpd.map_ref,maxlen=255,reload=next_transaction"`
	// Key is what an access map is asked with.
	Key    string   `cfg:"smtpd.key,enum=header.from.address|header.sender.address,reload=next_transaction"`
	Fields []string `cfg:"smtpd.fields,enum=from|sender,max=2,reload=next_transaction"`
	LuaRef string   `cfg:"smtpd.lua_ref,maxlen=255,reload=next_transaction"`
}

// HeaderCondition is a conjunction over the session and the header section
// (M10.2); an absent field does not constrain.
type HeaderCondition struct {
	Listeners     []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=next_transaction"`
	ClientIPs     []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=next_transaction"`
	ClientIPsNot  []string `cfg:"smtpd.client_ip_not_in,set=network,format=cidr,max=256,reload=next_transaction"`
	Authenticated bool     `cfg:"smtpd.authenticated,default=false,reload=next_transaction"`
	SenderIsNull  bool     `cfg:"smtpd.sender_is_null,default=false,reload=next_transaction"`
	// Matches holds when one field of the name fits the pattern and not
	// the exception, Count when their number does.
	Matches HeaderMatch `cfg:"smtpd.header_matches,reload=next_transaction"`
	Count   HeaderCount `cfg:"smtpd.header_count,reload=next_transaction"`
}

// HeaderMatch looks at each field of a name by itself, in one view of its
// value: as received, without folding, or with encoded words decoded too.
type HeaderMatch struct {
	Name    string `cfg:"smtpd.name,maxlen=76,reload=next_transaction"`
	View    string `cfg:"smtpd.view,enum=raw|unfolded|decoded,default=decoded,reload=next_transaction"`
	Pattern string `cfg:"smtpd.pattern,maxlen=1024,reload=next_transaction"`
	Unless  string `cfg:"smtpd.unless_pattern,maxlen=1024,reload=next_transaction"`
}

// HeaderCount compares the number of fields of a name; -1 is unset.
type HeaderCount struct {
	Name        string `cfg:"smtpd.name,maxlen=76,reload=next_transaction"`
	Equal       int64  `cfg:"smtpd.equal,min=-1,max=100000,default=-1,reload=next_transaction"`
	NotEqual    int64  `cfg:"smtpd.not_equal,min=-1,max=100000,default=-1,reload=next_transaction"`
	GreaterThan int64  `cfg:"smtpd.greater_than,min=-1,max=100000,default=-1,reload=next_transaction"`
}

// RcptRule is a static rule with an action, an access map, or an
// external entry (Policy Service, Nauthilus policy or Milter).
type RcptRule struct {
	ID     string        `cfg:"smtpd.id,maxlen=64,reload=next_transaction"`
	Mode   string        `cfg:"smtpd.mode,enum=enforce|observe,default=enforce,reload=next_transaction"`
	When   RcptCondition `cfg:"smtpd.when,reload=next_transaction"`
	Action string        `cfg:"smtpd.action,enum=permit|reject|defer|hold,reload=next_transaction"`
	// Use access_map looks up the recipient address, then its domain.
	// The unknown_* uses (M5) check DNS: the recipient domain like
	// unknown_sender_domain, the HELO name for an address or MX, the
	// client address for a PTR record.
	Use              string          `cfg:"smtpd.use,enum=access_map|account_access|unknown_recipient_domain|unknown_helo_hostname|unknown_reverse_client_hostname|dnsbl,reload=next_transaction"`
	MapRef           string          `cfg:"smtpd.map_ref,maxlen=255,reload=next_transaction"`
	PolicyServiceRef string          `cfg:"smtpd.policy_service_ref,maxlen=255,reload=next_transaction"`
	NauthilusRef     string          `cfg:"smtpd.nauthilus_ref,maxlen=255,reload=next_transaction"`
	MilterRef        string          `cfg:"smtpd.milter_ref,maxlen=255,reload=next_transaction"`
	HookRef          string          `cfg:"smtpd.mta_hook_ref,maxlen=255,reload=next_transaction"`
	Overrides        PolicyOverrides `cfg:"smtpd.overrides,reload=next_transaction"`
	OnError          string          `cfg:"smtpd.on_error,enum=defer|continue,reload=next_transaction"`
	LuaRef           string          `cfg:"smtpd.lua_ref,maxlen=255,reload=next_transaction"`
	// Zones are the block lists of smtpd.use: dnsbl, Codes the answers
	// that count as a listing; none counts every one (M10.2).
	Zones []string `cfg:"smtpd.dnsbl_zones,format=hostname,max=16,reload=next_transaction"`
	Codes []string `cfg:"smtpd.dnsbl_codes,format=cidr,max=64,reload=next_transaction"`
}

// RcptCondition is a conjunction; an absent field does not constrain.
type RcptCondition struct {
	Listeners     []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=next_transaction"`
	Ingress       []string `cfg:"smtpd.ingress_in,enum=smtp|submission|lmtp|jmap,max=4,reload=next_transaction"`
	Authenticated bool     `cfg:"smtpd.authenticated,default=false,reload=next_transaction"`
	ClientIPs     []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=next_transaction"`
	// ClientIPsNot (M5) excludes clients in these CIDR prefixes, like a
	// Postfix smtpd_milter_maps DISABLE entry.
	ClientIPsNot     []string `cfg:"smtpd.client_ip_not_in,set=network,format=cidr,max=256,reload=next_transaction"`
	RecipientDomains []string `cfg:"smtpd.recipient_domain_in,set=string,format=hostname,max=1024,reload=next_transaction"`
	// SenderIsNull and SenderIsNotNull (M5) match a transaction by its
	// reverse-path, like a Postfix restriction class that checks the
	// sender of a recipient, such as an address that takes only
	// delivery status notifications.
	SenderIsNull    bool `cfg:"smtpd.sender_is_null,default=false,reload=next_transaction"`
	SenderIsNotNull bool `cfg:"smtpd.sender_is_not_null,default=false,reload=next_transaction"`
	// ClientCerts (M5): SHA-256 fingerprints of client certificates, like
	// Postfix check_ccert_access.
	ClientCerts []string `cfg:"smtpd.tls_client_fingerprint_in,format=sha256,max=1000,reload=next_transaction"`
}

// MailCondition is a conjunction; an absent field does not constrain.
type MailCondition struct {
	Listeners []string `cfg:"smtpd.listener_in_ref,set=string,max=64,reload=next_transaction"`
	// Ingress is the listener's protocol: smtp, submission or lmtp, or jmap for
	// a native submission.
	Ingress      []string `cfg:"smtpd.ingress_in,enum=smtp|submission|lmtp|jmap,max=4,reload=next_transaction"`
	SenderIsNull bool     `cfg:"smtpd.sender_is_null,default=false,reload=next_transaction"`
	// SenderIsNotNull (M5.3) keeps a rule to a transaction with a sender,
	// like Postfix, which skips its sender login checks for the null
	// reverse-path.
	SenderIsNotNull bool     `cfg:"smtpd.sender_is_not_null,default=false,reload=next_transaction"`
	SenderAddresses []string `cfg:"smtpd.sender_address_in,set=string,format=address,max=1024,reload=next_transaction"`
	// SenderAddressesNot (M5) excludes these senders, so a later
	// sender_login map need not know an address an earlier one serves.
	SenderAddressesNot []string `cfg:"smtpd.sender_address_not_in,set=string,format=address,max=1024,reload=next_transaction"`
	SenderDomains      []string `cfg:"smtpd.sender_domain_in,set=string,format=hostname,max=1024,reload=next_transaction"`
	Authenticated      bool     `cfg:"smtpd.authenticated,default=false,reload=next_transaction"`
	ClientIPs          []string `cfg:"smtpd.client_ip_in,set=network,format=cidr,max=256,reload=next_transaction"`
	// ClientIPsNot (M5) excludes clients in these CIDR prefixes, like a
	// Postfix smtpd_milter_maps DISABLE entry.
	ClientIPsNot []string `cfg:"smtpd.client_ip_not_in,set=network,format=cidr,max=256,reload=next_transaction"`
}

// LookupMap is a named lookup source: static entries, or with
// ConnectionRef the data set Name of a connection.
type LookupMap struct {
	// Type regexp (M5) tries Patterns in order instead of Entries.
	Type string `cfg:"lookup.type,enum=static|regexp|list|lmdb|cdb,default=static,reload=next_transaction"`
	// MapsRef (M5.3) are the members of a list map, asked in order like
	// the maps of a Postfix map list: the first hit answers, a miss asks
	// the next member, an error answers at once.
	MapsRef []string `cfg:"lookup.maps_ref,max=8,maxlen=64,reload=next_transaction"`
	// ConnectionRef names a lookup.connections entry; Name is the
	// external map name, sent unchanged.
	ConnectionRef string `cfg:"lookup.connection_ref,maxlen=64,reload=restart"`
	Name          string `cfg:"lookup.name,maxlen=256,reload=restart"`
	// Path is the file of an lmdb map (M9.1), an immutable local map built
	// by switchpost-map. Each generation opens the file it finds and keeps
	// it, so a new file takes effect at the reload after it was published.
	Path string `cfg:"lookup.path,format=abspath,maxlen=4096,reload=next_transaction"`
	// Service selects the switchpost.lookup.v1 service of a gRPC
	// connection (proposal): map (MapService), access (AccessService) or
	// sender (SenderService). Socketmap has only maps.
	Service string `cfg:"lookup.service,enum=map|access|sender|recipient,default=map,reload=restart"`
	// Entries map a key to its values; for sender_login an address to
	// the accounts that may use it.
	Entries map[string][]string `cfg:"lookup.entries,scalar,max=100000,maxlen=320,reload=next_transaction"`
	// Patterns are the entries of a regexp map, tried in order; the
	// first RE2 expression that matches the key gives its values, which
	// may name submatches as $1 or ${name}.
	Patterns []MapPattern `cfg:"lookup.patterns,max=1000,reload=next_transaction"`
}

// MapPattern is one entry of a regexp map.
type MapPattern struct {
	Expr   string   `cfg:"lookup.pattern,required,maxlen=1024,reload=next_transaction"`
	Values []string `cfg:"lookup.values,required,format=template,max=100,maxlen=320,reload=next_transaction"`
}

// Regexp reports a regexp map.
func (m LookupMap) Regexp() bool { return m.Type == "regexp" }

// List reports a list map (M5.3).
func (m LookupMap) List() bool { return m.Type == "list" }

// File reports a map file on this host, in either format (M9.1, M17.2).
func (m LookupMap) File() bool { return m.Type == "lmdb" || m.Type == "cdb" }

// Dynamic reports a map whose entries load does not see: one behind a
// connection or in a file. Its values are checked when they are looked up.
func (m LookupMap) Dynamic() bool { return m.ConnectionRef != "" || m.File() }

// AliasLimits bound one RCPT's alias expansion; exceeding one defers the
// RCPT, never truncates it.
type AliasLimits struct {
	MaxDepth         int64    `cfg:"lookup.max_depth,min=1,max=16,default=12,reload=next_transaction"`
	MaxDirectTargets int64    `cfg:"lookup.max_direct_targets,min=1,max=10000,default=100,reload=next_transaction"`
	MaxReferences    int64    `cfg:"lookup.max_references,min=1,max=100000,default=4096,reload=next_transaction"`
	MaxCalls         int64    `cfg:"lookup.max_calls,min=1,max=10000,default=512,reload=next_transaction"`
	Timeout          Duration `cfg:"lookup.timeout,min=10ms,max=60s,default=5s,reload=next_transaction"`
}

// LookupConnection is one external lookup service (ARCHITECTURE "Common
// lookup interface for gRPC and Socketmap"). Receive opens its clients
// at start; until receive reloads, a change needs a restart.
type LookupConnection struct {
	// Type srsmail (M6.1) validates SRS return addresses against the
	// srsmail forwarding service; its one map is srs_return.
	Type string `cfg:"lookup.type,required,enum=socketmap|grpc|srsmail,reload=next_transaction"`
	// Endpoint is "unix:/path" or "host:port" for socketmap, "host:port"
	// for grpc, "unix:/path" of the private API for srsmail.
	Endpoint string `cfg:"lookup.endpoint,required,maxlen=4096,reload=next_transaction"`
	// Network: as milter.network, for socketmap.
	Network         string   `cfg:"lookup.network,enum=loopback|private,default=loopback,reload=next_transaction"`
	MaxQueryBytes   int64    `cfg:"lookup.max_query_bytes,min=16,max=1048576,default=10000,reload=next_transaction"`
	MaxReplyBytes   int64    `cfg:"lookup.max_reply_bytes,min=16,max=1048576,default=100000,reload=next_transaction"`
	MaxLengthDigits int64    `cfg:"lookup.max_length_digits,min=1,max=10,default=10,reload=next_transaction"`
	ConnectTimeout  Duration `cfg:"lookup.connect_timeout,min=10ms,max=1m,default=1s,reload=next_transaction"`
	WriteTimeout    Duration `cfg:"lookup.write_timeout,min=10ms,max=1m,default=1s,reload=next_transaction"`
	ReadTimeout     Duration `cfg:"lookup.read_timeout,min=10ms,max=1m,default=5s,reload=next_transaction"`
	LookupTimeout   Duration `cfg:"lookup.lookup_timeout,min=10ms,max=1m,default=6s,reload=next_transaction"`
	IdleTimeout     Duration `cfg:"lookup.idle_timeout,min=1s,max=1h,default=10s,reload=next_transaction"`
	MaxAge          Duration `cfg:"lookup.max_connection_age,min=1s,max=24h,default=100s,reload=next_transaction"`
	// MTLS authenticates both sides of a grpc connection.
	MTLS LookupMTLS `cfg:"lookup.mtls,reload=next_transaction"`
	// Token is the bearer token of an srsmail connection's return
	// principal.
	Token Secret `cfg:"lookup.token,reload=next_transaction"`
}

// LookupMTLS is the mutual TLS of a gRPC lookup connection: the provider
// is verified against CAFile and ServerName, SwitchPost presents Chain.
type LookupMTLS struct {
	ServerName string `cfg:"lookup.server_name,format=hostname,reload=next_transaction"`
	CAFile     string `cfg:"lookup.ca_file,format=abspath,reload=next_transaction"`
	Chain      Secret `cfg:"lookup.chain,reload=next_transaction"`
	PrivateKey Secret `cfg:"lookup.private_key,reload=next_transaction"`
}

// LuaPlatform holds the engine bounds of the Lua 5.1 profile. JIT compiles hot
// loops to native code; the workers refuse it where the platform is not
// qualified (internal/luavm).
type LuaPlatform struct {
	JIT             bool     `cfg:"lua.jit,default=false,reload=next_transaction"`
	WorkerGrace     Duration `cfg:"lua.worker_grace,min=1ms,max=5s,default=50ms,reload=next_transaction"`
	MaxMessageCalls int64    `cfg:"lua.max_message_calls,min=1,max=100000,default=256,reload=next_transaction"`
	StackFrames     int64    `cfg:"lua.stack_frames,min=16,max=4096,default=128,reload=next_transaction"`
	Registers       int64    `cfg:"lua.registers,min=256,max=1048576,default=4096,reload=next_transaction"`
	MaxCodeBytes    int64    `cfg:"lua.max_code_bytes,min=4096,max=67108864,default=1048576,reload=next_transaction"`
	CPUTimeout      Duration `cfg:"lua.cpu_timeout,min=1ms,max=30s,default=20ms,reload=next_transaction"`
	MaxMessageCPU   Duration `cfg:"lua.max_message_cpu,min=1ms,max=5m,default=500ms,reload=next_transaction"`
	MaxIPCBytes     int64    `cfg:"lua.max_ipc_bytes,min=4096,max=16777216,default=131072,reload=next_transaction"`
}

// LuaWorker sizes the restricted worker processes of an instance.
type LuaWorker struct {
	Processes      int64    `cfg:"lua.processes,min=1,max=64,default=2,reload=next_transaction"`
	MaxWaiting     int64    `cfg:"lua.max_waiting,min=0,max=4096,default=16,reload=next_transaction"`
	MemoryBytes    int64    `cfg:"lua.memory_bytes,min=16777216,max=17179869184,default=134217728,reload=next_transaction"`
	MaxSourceBytes int64    `cfg:"lua.max_source_bytes,min=1024,max=4194304,default=262144,reload=next_transaction"`
	CompileTimeout Duration `cfg:"lua.compile_timeout,min=100ms,max=30s,default=1s,reload=next_transaction"`
	MaxRestarts    int64    `cfg:"lua.max_restarts,min=1,max=1000,default=3,reload=next_transaction"`
	RestartWindow  Duration `cfg:"lua.restart_window,min=1s,max=24h,default=1m,reload=next_transaction"`
}

// LuaBudget bounds one invocation of an instance's bindings.
type LuaBudget struct {
	Timeout        Duration `cfg:"lua.timeout,min=1ms,max=30s,default=25ms,reload=next_transaction"`
	MaxInputBytes  int64    `cfg:"lua.max_input_bytes,min=1024,max=16777216,default=65536,reload=next_transaction"`
	MaxOutputBytes int64    `cfg:"lua.max_output_bytes,min=256,max=1048576,default=8192,reload=next_transaction"`
	MaxDepth       int64    `cfg:"lua.max_depth,min=1,max=64,default=8,reload=next_transaction"`
	MaxLookups     int64    `cfg:"lua.max_lookups,min=0,max=256,default=8,reload=next_transaction"`
}

// LuaBindingBudget lowers the instance budget for one binding; an
// absent field inherits it.
type LuaBindingBudget struct {
	Timeout        Duration `cfg:"lua.timeout,max=30s,reload=next_transaction"`
	MaxInputBytes  int64    `cfg:"lua.max_input_bytes,min=0,max=16777216,default=0,reload=next_transaction"`
	MaxOutputBytes int64    `cfg:"lua.max_output_bytes,min=0,max=1048576,default=0,reload=next_transaction"`
	MaxDepth       int64    `cfg:"lua.max_depth,min=0,max=64,default=0,reload=next_transaction"`
	MaxLookups     int64    `cfg:"lua.max_lookups,min=-1,max=256,default=-1,reload=next_transaction"`
}

// LuaBinding is one lua.bindings entry: a script export bound to one
// registry stage with its mode, error policy and grants (ARCHITECTURE
// "Binding and grants"). An omitted grant is empty.
type LuaBinding struct {
	APIVersion int64    `cfg:"lua.api_version,required,min=1,max=1,reload=next_transaction"`
	Language   string   `cfg:"lua.language,required,enum=lua51,reload=next_transaction"`
	File       string   `cfg:"lua.file,required,maxlen=1024,reload=next_transaction"`
	SHA256     string   `cfg:"lua.sha256,maxlen=64,reload=next_transaction"`
	Stage      string   `cfg:"lua.stage,required,maxlen=64,reload=next_transaction"`
	Mode       string   `cfg:"lua.mode,required,enum=observe|enforce,reload=next_transaction"`
	OnError    string   `cfg:"lua.on_error,required,enum=continue|defer|disable_auth|block_activation|unavailable,reload=next_transaction"`
	Read       []string `cfg:"lua.read,maxlen=64,max=64,reload=next_transaction"`
	Required   []string `cfg:"lua.required,maxlen=64,max=64,reload=next_transaction"`
	Actions    []string `cfg:"lua.actions,maxlen=64,max=16,reload=next_transaction"`
	ReplyKeys  []string `cfg:"lua.reply_keys,maxlen=64,max=64,reload=next_transaction"`
	ReasonKeys []string `cfg:"lua.reason_keys,maxlen=64,max=256,reload=next_transaction"`
	Operations []string `cfg:"lua.operations,maxlen=32,max=6,reload=next_transaction"`
	// ReadHeaders (M18) narrows ctx.headers to these fields; without it a
	// binding that may read the headers sees all of them.
	ReadHeaders []string `cfg:"lua.read_header_names,maxlen=998,max=256,reload=next_transaction"`
	// HeaderNames restricts additions and changes of existing fields.
	HeaderNames  []string `cfg:"lua.header_names,maxlen=998,max=256,reload=next_transaction"`
	Maps         []string `cfg:"lua.map_allowlist_ref,maxlen=255,max=64,reload=next_transaction"`
	Routes       []string `cfg:"lua.route_allowlist_ref,maxlen=64,max=256,reload=next_transaction"`
	Classes      []string `cfg:"lua.class_allowlist_ref,maxlen=64,max=256,reload=next_transaction"`
	RetryProfile []string `cfg:"lua.retry_profile_allowlist_ref,maxlen=64,max=256,reload=next_transaction"`
	Categories   []string `cfg:"lua.categories,maxlen=64,max=256,reload=next_transaction"`
	Findings     []string `cfg:"lua.findings,maxlen=64,max=256,reload=next_transaction"`
	Explanations []string `cfg:"lua.explanations,maxlen=64,max=256,reload=next_transaction"`

	ParamSchema map[string]LuaParam `cfg:"lua.param_schema,max=64,reload=next_transaction"`
	// Params are written as strings and read by the schema's type.
	Params map[string][]string `cfg:"lua.params,scalar,max=64,maxlen=4096,reload=next_transaction"`
	Budget LuaBindingBudget    `cfg:"lua.budget,reload=next_transaction"`
}

// LuaParam declares one free parameter of a binding.
type LuaParam struct {
	Type     string   `cfg:"lua.type,required,enum=string|integer|boolean|strings|integers|booleans,reload=next_transaction"`
	Required bool     `cfg:"lua.required,default=false,reload=next_transaction"`
	Min      int64    `cfg:"lua.min,min=-9007199254740991,max=9007199254740991,default=-9007199254740991,reload=next_transaction"`
	Max      int64    `cfg:"lua.max,min=-9007199254740991,max=9007199254740991,default=9007199254740991,reload=next_transaction"`
	Allowed  []string `cfg:"lua.allowed,maxlen=4096,max=256,reload=next_transaction"`
}

// CleanupRule is one cleanup.before_queue_rules entry: a Lua binding at
// cleanup.before_queue, or a static action, under a condition.
type CleanupRule struct {
	ID     string           `cfg:"cleanup.id,maxlen=64,reload=next_transaction"`
	Mode   string           `cfg:"cleanup.mode,enum=enforce|observe,default=enforce,reload=next_transaction"`
	When   CleanupCondition `cfg:"cleanup.when,reload=next_transaction"`
	Action string           `cfg:"cleanup.action,enum=permit|reject|defer,reload=next_transaction"`
	LuaRef string           `cfg:"cleanup.lua_ref,maxlen=255,reload=next_transaction"`
	// MIMEHeaderMapRef (M5) names a regexp map searched with every
	// Content-* field of the message, its body parts and encapsulated
	// messages, unfolded, like Postfix mime_header_checks: REJECT or
	// DEFER refuses the message, INFO logs, OK and DUNNO go on.
	MIMEHeaderMapRef string `cfg:"cleanup.mime_header_map_ref,maxlen=255,reload=next_transaction"`
	// HeaderMapRef and BodyMapRef (M5) work the same way on every field
	// of the message's own header section and on every body line, like
	// Postfix header_checks and body_checks.
	HeaderMapRef string `cfg:"cleanup.header_map_ref,maxlen=255,reload=next_transaction"`
	BodyMapRef   string `cfg:"cleanup.body_map_ref,maxlen=255,reload=next_transaction"`
	// HookRef names a local hook adapter for this stage (not
	// implemented: no adapter contract supports before_queue yet).
	HookRef string `cfg:"cleanup.hook_ref,maxlen=255,reload=next_transaction"`
}

// CleanupCondition is a conjunction; an absent field does not constrain.
// Origin system is a core-generated report (none in this build); every
// message receive accepts is external.
type CleanupCondition struct {
	Origins      []string `cfg:"cleanup.origin_in,enum=external|system,max=2,reload=next_transaction"`
	MessageKinds []string `cfg:"cleanup.message_kind_in,enum=message|dsn,max=2,reload=next_transaction"`
	Ingress      []string `cfg:"cleanup.ingress_in,enum=smtp|submission|lmtp|jmap,max=4,reload=next_transaction"`
}

// LuaCall is a call site without a rule list.
type LuaCall struct {
	Stage      string `cfg:"lua.stage,required,maxlen=64,reload=next_transaction"`
	BindingRef string `cfg:"lua.binding_ref,required,maxlen=255,reload=next_transaction"`
}
