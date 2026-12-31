from cvengine.ai_profiles import PROFILES
from cvengine.crypto_fields import ENCRYPTED_COLUMN_LENGTH, EncryptedCharField, EncryptedJSONField
from django.db import models
from cvengine.definitions import *
from django.contrib.auth.models import User


class Org(models.Model):
	"""Top of the tenancy hierarchy: Organization -> Project.

	(Named Org in code because targetApp.Organization already means a group of targets.)
	"""
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=500)
	slug = models.SlugField(unique=True)
	require_mfa = models.BooleanField(default=False)
	created_at = models.DateTimeField(auto_now_add=True)
	# Set when an administrator deletes the organization: a background job (cveFeed.tenant_delete) then removes its projects and
	# everything under them in small batches, and the row itself last. Administration lists it as being deleted until then.
	deleting_at = models.DateTimeField(null=True, blank=True)

	def __str__(self):
		return self.name


class LiveProjectManager(models.Manager):
	"""``Project.objects``: the projects that are not being deleted. A project an administrator deleted disappears at once from every list,
	picker, page and Sentinel scope that reads projects through it, so nothing new is scanned or shown for it, while the background job
	(cveFeed.tenant_delete) removes its rows. ``Project.all_objects`` (and Django's base manager, which related lookups and deletes use)
	still reads every row."""

	def get_queryset(self):
		return super().get_queryset().filter(deleting_at__isnull=True)


class Project(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=500)
	slug = models.SlugField(unique=True)
	insert_date = models.DateTimeField()
	org = models.ForeignKey(Org, on_delete=models.SET_NULL, null=True, blank=True, related_name='projects')
	# Set when an administrator deletes the project (or its organization): see LiveProjectManager and cveFeed.tenant_delete
	deleting_at = models.DateTimeField(null=True, blank=True)

	objects = LiveProjectManager()
	all_objects = models.Manager()

	def __str__(self):
		return self.slug

	def clean(self):
		from django.core.exceptions import ValidationError
		from tenancy.roles import ALL_PROJECTS, is_reserved_project
		if is_reserved_project(self.slug):
			raise ValidationError({'slug': f'"{ALL_PROJECTS}" is reserved for the all-projects view'})

	def save(self, *args, **kwargs):
		# the reserved slug of the all-projects view can never name a real project, whichever code path creates it
		from tenancy.roles import ALL_PROJECTS, is_reserved_project
		if is_reserved_project(self.slug):
			raise ValueError(f'"{ALL_PROJECTS}" is reserved for the all-projects view and cannot be a project slug')
		super().save(*args, **kwargs)


class AIProviderSettings(models.Model):
	"""Single-row config for the model-agnostic AI layer (see cvengine/ai_providers.py).

	The API key lives here (Postgres), set via the settings UI, never in git or .env.
	"""
	PROVIDER_CHOICES = [(profile.id, profile.label) for profile in PROFILES.values()]  # the provider table (cvengine/ai_profiles.py)
	id = models.AutoField(primary_key=True)
	provider = models.CharField(max_length=32, choices=PROVIDER_CHOICES, default='anthropic')
	model = models.CharField(max_length=200, blank=True, default='')
	api_key = EncryptedCharField(max_length=ENCRYPTED_COLUMN_LENGTH, blank=True, default='')
	base_url = models.CharField(max_length=500, blank=True, default='')
	enabled = models.BooleanField(default=False)
	# Auto-fire: on a new FIRE/SMOKE CVE the AI picks targets and starts scans.
	auto_fire = models.BooleanField(default=False)
	auto_fire_engine_id = models.IntegerField(null=True, blank=True)  # scanEngine.EngineType id
	auto_fire_max_scans = models.IntegerField(default=200)  # hosts tested per CVE (the column keeps its old name)
	# How many times a day the model may be asked to plan validation checks (each is a paid request): in total, and for one project.
	plan_daily_total = models.PositiveIntegerField(default=200)
	plan_daily_per_project = models.PositiveIntegerField(default=20)
	# How many CVEs a day the model may write or revise guidance for (each is a paid request); the catalogue is covered in this many days.
	cve_guidance_daily = models.PositiveIntegerField(default=25, db_default=25)
	# How a request is made. Empty (NULL or '') means "not set here": the request then follows the environment variable of the same name
	# (CVENGINE_AI_TIMEOUT and the others) and then the provider's own default (cvengine/ai_profiles.py), so an install that never touches
	# these sends exactly what it did before. The ranges are in ai_profiles.NUMBER_SETTINGS and are enforced by the settings API.
	request_timeout = models.PositiveIntegerField(null=True, blank=True)  # seconds to wait for an answer
	connect_timeout = models.PositiveIntegerField(null=True, blank=True)  # seconds to reach the server
	max_tokens = models.PositiveIntegerField(null=True, blank=True)  # the reply limit, for every stage
	context_tokens = models.PositiveIntegerField(null=True, blank=True)  # Ollama's num_ctx
	structured_mode = models.CharField(max_length=8, blank=True, default='', db_default='')  # '', auto, all, off
	reasoning = models.CharField(max_length=8, blank=True, default='', db_default='')  # '', default, off, low, medium, high, max
	keep_alive = models.CharField(max_length=8, blank=True, default='', db_default='')  # Ollama: 30m, 1h, 0, -1
	# The model for the nuclei tag choice (stages nuclei_tag_selection and nuclei_targeting). '' = the default, resolved when it is read: the
	# cheapest haiku the provider lists as available, else the model above (cvengine/ai_nuclei_model.py). Never written by a migration.
	nuclei_model = models.CharField(max_length=200, blank=True, default='', db_default='')
	# The bulk model of the high-volume stages (cvengine/ai_routing.py STAGE_MODEL). '' = the provider's cheapest current model.
	bulk_model = models.CharField(max_length=200, blank=True, default='', db_default='')
	use_bulk_model = models.BooleanField(default=True, db_default=True)  # off: every stage uses the model above, as before
	# The AI money budget in USD (cveFeed/ai_budget.py). NULL = not set here: CVENGINE_AI_MONTHLY_BUDGET_USD / _DAILY_ then apply, else no limit.
	monthly_budget_usd = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
	daily_budget_usd = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
	# percent of the daily dollars and of each AI hand-out reserved for writing checks (cveFeed.ai_budget.check_share); empty: the .env value, else 15
	check_writing_share = models.PositiveSmallIntegerField(null=True, blank=True)
	# CVE product names the model is asked to map a day (cveFeed.alias_author, docs/ALIAS-AUTHOR.md); 0 turns the name mapping author off
	alias_names_per_day = models.PositiveIntegerField(default=300, db_default=300)
	verified_at = models.DateTimeField(null=True, blank=True)
	verified_provider = models.CharField(max_length=32, blank=True, default='')
	verified_model = models.CharField(max_length=200, blank=True, default='')

	def __str__(self):
		return f'{self.provider}:{self.model or "default"}'


class ChaosAPIKey(models.Model):
	id = models.AutoField(primary_key=True)
	key = EncryptedCharField(max_length=ENCRYPTED_COLUMN_LENGTH)

	def __str__(self):
		return 'Chaos API key (the value is never shown)'
	

ROLE_ADMIN, ROLE_USER, ROLE_AUDIT, ROLE_PENTESTER = 'admin', 'user', 'audit', 'pentester'
ROLE_CHOICES = [
	(ROLE_ADMIN, 'Admin (change settings)'),
	(ROLE_USER, 'User (add, scan, reports)'),
	(ROLE_AUDIT, 'Audit (read only)'),
	(ROLE_PENTESTER, 'Pentester (bug bounty workflow)'),
]


class OrgMembership(models.Model):
	"""A role across every project in an organization."""
	user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='org_memberships')
	org = models.ForeignKey(Org, on_delete=models.CASCADE, related_name='memberships')
	role = models.CharField(max_length=16, choices=ROLE_CHOICES, default=ROLE_AUDIT)

	class Meta:
		unique_together = ('user', 'org')

	def __str__(self):
		return f'{self.user} is {self.role} in {self.org}'


class ProjectMembership(models.Model):
	"""A role in one project; overrides the user's org-level role for that project."""
	user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='project_memberships')
	project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='memberships')
	role = models.CharField(max_length=16, choices=ROLE_CHOICES, default=ROLE_AUDIT)

	class Meta:
		unique_together = ('user', 'project')

	def __str__(self):
		return f'{self.user} is {self.role} in {self.project}'


class UserProfile(models.Model):
	"""Per-user flags: bug bounty opt-in and TOTP MFA state."""
	user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='tenancy_profile')
	bugbounty_enabled = models.BooleanField(default=False)
	mfa_enabled = models.BooleanField(default=False)
	mfa_secret = EncryptedCharField(max_length=ENCRYPTED_COLUMN_LENGTH, blank=True, default='')  # the TOTP seed: encrypted at rest
	recovery_codes = models.JSONField(default=list, blank=True)  # keyed hashes of unused codes (tenancy.mfa)
	mfa_last_step = models.BigIntegerField(default=0)  # last accepted TOTP step, blocks code replay
	onboarded = models.BooleanField(default=False)  # finished the first-run wizard
	must_change_password = models.BooleanField(default=False)  # set when an admin issued a temporary password
	nudges = models.JSONField(default=dict, blank=True, db_default={})  # gentle reminders' per-person state, e.g. cveFeed.wp_token_nudge

	def __str__(self):
		return f'profile of {self.user}'


class OidcIdentity(models.Model):
	"""A person's account at an OpenID Connect provider, linked to one user (tenancy.oidc). The provider's issuer and subject identify it,
	never the email: an address can change hands, the subject cannot. A link is made on a first sign-in whose verified email matches the
	user (with CVENGINE_OIDC_MATCH_EMAIL on), when single sign-on creates the user, or by an administrator (manage.py oidc_link)."""
	user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='oidc_identities')
	issuer = models.CharField(max_length=300)
	subject = models.CharField(max_length=255)
	email = models.CharField(max_length=254, blank=True, default='')  # the verified address at the last sign-in, for the admin's eyes only
	created_at = models.DateTimeField(auto_now_add=True)
	last_login_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['issuer', 'subject'], name='uniq_oidc_issuer_subject')]

	def __str__(self):
		return f'{self.issuer} {self.subject} for {self.user}'


class ApiToken(models.Model):
	"""Bearer token for agents (REST /api/v1 and MCP /mcp/). Only a hash is stored.

	A token acts as its user: same org/project memberships, same roles. read_only
	narrows it further (GET and read-only MCP tools only).
	"""
	user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='api_tokens')
	name = models.CharField(max_length=100)
	key_hash = models.CharField(max_length=64, unique=True)
	prefix = models.CharField(max_length=12)  # the first 4 characters of the token (always the fixed 'cve_' marker): shown in the UI with `suffix`, never more
	suffix = models.CharField(max_length=2, blank=True, default='', db_default='')  # the last 2 characters; '' for a token made before they were kept (only a hash of it exists, so they cannot be recovered)
	read_only = models.BooleanField(default=False)
	created_at = models.DateTimeField(auto_now_add=True)
	last_used_at = models.DateTimeField(null=True, blank=True)
	expires_at = models.DateTimeField(null=True, blank=True)
	revoked = models.BooleanField(default=False)
	# Hosts, IPs or CIDRs this agent has registered as its responsibility (narrows /work).
	assets = models.JSONField(default=list, blank=True)
	# "full": acts as its user everywhere. "inventory": a host reporter's token (cveFeed.host_inventory); it can post one project's
	# inventory reports and do nothing else, so a token left on a server is worth little if it leaks.
	scope = models.CharField(max_length=12, default='full', db_default='full')
	project = models.ForeignKey('Project', null=True, blank=True, on_delete=models.CASCADE, related_name='+')  # the one project an inventory token reports to

	def __str__(self):
		return f'{self.name} ({self.hint}) for {self.user}'

	@property
	def hint(self):
		"""What the screens show of the token: its first 4 and last 2 characters (just the first 4 when the last are not known), never more."""
		return f'{self.prefix[:4]}...{self.suffix[-2:]}' if self.suffix else f'{self.prefix[:4]}...'


class SystemTimings(models.Model):
	"""Single-row, App Admin editable timings. Saving applies them to the beat schedule; workers read the
	timeouts at the start of each run."""
	cve_sync_minutes = models.PositiveIntegerField(default=30)       # how often the cve.now feed is read
	hygiene_hour_utc = models.PositiveSmallIntegerField(default=3)   # daily certificate/TLS/email sweep
	ct_watch_minutes = models.PositiveIntegerField(default=20)       # how often every target is re-checked against crt.sh
	# a lookup crt.sh cannot answer asks Cert Spotter instead (cveFeed.ctmonitor); CVENGINE_CT_FALLBACK=0 turns it off whatever this says
	ct_fallback_source = models.BooleanField(default=True, db_default=True)
	discovery_timeout_hours = models.PositiveSmallIntegerField(default=6)
	nuclei_timeout_hours = models.PositiveSmallIntegerField(default=4)

	@classmethod
	def current(cls):
		return cls.objects.first() or cls()


class SetupWizard(models.Model):
	"""Single-row, server-side state of the first-run setup wizard (cveFeed.setup_flow): what each step saved, which were skipped, and when it was
	completed. Stored on the server so the wizard resumes from any browser and a finished one never comes back. Holds no secret: a key or password
	goes to its own settings row the moment it is entered and is never kept here."""
	started_at = models.DateTimeField(null=True, blank=True)
	completed_at = models.DateTimeField(null=True, blank=True)
	completed_by = models.CharField(max_length=150, blank=True, default='')
	data = models.JSONField(default=dict, blank=True)

	@classmethod
	def current(cls):
		return cls.objects.first() or cls()


class ScanPolicy(models.Model):
	"""Single-row App Admin setting for what the scanners may run (Settings > Scan engines)."""
	id = models.AutoField(primary_key=True)
	# Only with the owner's switch CVENGINE_ALLOW_OWNER_HELD_CHECKS (cveFeed.held_templates); without it only read-only templates run, whatever is stored.
	# On (the default): every template Nuclei ships may run (the AI-written ones always stay read-only). Off: only Nuclei templates
	# whose own text is a read-only check run.
	nuclei_all_templates = models.BooleanField(default=True, db_default=True)
	# On (the default since dashboard 0042, for a new install and for an upgraded one where no person chose off): Nuclei's default-login and bruteforce
	# templates, which try a product's vendor default logins on its login form, run and the targeted pass may pick them, so a panel still on its factory
	# password is found. Off: an App Admin turned it off; no check that sends credentials runs and the targeted pass never picks those tags.
	allow_credential_checks = models.BooleanField(default=True, db_default=True)

	@classmethod
	def current(cls):
		return cls.objects.first() or cls()


class IpAccessControl(models.Model):
	"""Single-row App Admin toggle. When enabled, IpAllowlistMiddleware blocks every request (web UI,
	admin, agent API, everything) whose connecting IP does not match an IpAllowlistEntry."""
	enabled = models.BooleanField(default=False)

	@classmethod
	def current(cls):
		return cls.objects.first() or cls()


class IpAllowlistEntry(models.Model):
	"""One allowed IP or CIDR (e.g. "203.0.113.4" or "203.0.113.0/24", IPv4 or IPv6)."""
	cidr = models.CharField(max_length=64)
	label = models.CharField(max_length=200, blank=True, default='')
	created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	created_at = models.DateTimeField(auto_now_add=True)

	def __str__(self):
		return f'{self.cidr} ({self.label})' if self.label else self.cidr


class AbuseStrike(models.Model):
	"""One rejected request that carried an attack payload (command or SQL injection, path traversal, ...).
	Strikes add up per user and per IP; enough of them inside the window trigger an automatic action (cvengine.input_guard). A strike of weight 0
	was a navigation a link can start (Sec-Fetch-Site none or same-origin on a GET): rejected and kept for the record, never counted."""
	user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	username = models.CharField(max_length=150, blank=True, default='')
	ip = models.CharField(max_length=64, blank=True, default='')
	weight = models.PositiveSmallIntegerField(default=1)
	category = models.CharField(max_length=40)
	field = models.CharField(max_length=80, blank=True, default='')
	sample = models.CharField(max_length=200, blank=True, default='')  # truncated, for the admin to judge
	path = models.CharField(max_length=200, blank=True, default='')
	created_at = models.DateTimeField(auto_now_add=True)

	class Meta:
		ordering = ['-created_at']


class AbuseBan(models.Model):
	"""An automatic (or manual) block of an IP address. Lift a ban by setting ``lifted`` (admin UI). The input guard no longer disables
	accounts (it ends the offending session and writes the audit log); rows with a user and no address are from older releases, when it did."""
	ip = models.CharField(max_length=64, blank=True, default='', db_index=True)
	user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	username = models.CharField(max_length=150, blank=True, default='')
	reason = models.CharField(max_length=300)
	created_at = models.DateTimeField(auto_now_add=True)
	expires_at = models.DateTimeField(null=True, blank=True)  # null = until an admin lifts it
	lifted = models.BooleanField(default=False)

	class Meta:
		ordering = ['-created_at']

	def __str__(self):
		return f'{self.ip or self.username}: {self.reason}'


class AuditLog(models.Model):
	"""Who changed what in administration: accounts, memberships, organizations, projects, timings."""
	actor = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	actor_name = models.CharField(max_length=150, blank=True, default='')
	action = models.CharField(max_length=60)
	target = models.CharField(max_length=300, blank=True, default='')
	org = models.ForeignKey(Org, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	detail = models.JSONField(default=dict, blank=True)
	created_at = models.DateTimeField(auto_now_add=True)

	class Meta:
		ordering = ['-id']
		# the weekly prune of the routine Sentinel rows (cveFeed.maintenance) and every lookup of one action newest or oldest first
		indexes = [models.Index(fields=['action', 'id'], name='auditlog_action_id_idx')]

	def __str__(self):
		return f'{self.actor_name} {self.action} {self.target}'

	# The routine Sentinel task lifecycle rows (about 20,000 a day on a busy host, the same actions the weekly prune removes): progress records the
	# Sentinel re-derives, written inside the claim and expiry transactions of the busiest tables. They keep the server wide relaxed commit. Every
	# other row (credentials, revocations, bans, secret reads, administration) commits durably, so a crash cannot lose it (usage_stamps.durable_commit).
	RELAXED_ACTIONS = frozenset(('sentinel.task.claim', 'sentinel.task.accept', 'sentinel.task.complete', 'sentinel.task.expire',
								 'sentinel.task.expire_sweep'))

	def save(self, *args, **kwargs):
		if self.action in self.RELAXED_ACTIONS:
			return super().save(*args, **kwargs)
		from django.db import router
		from cvengine.usage_stamps import durable_commit
		with durable_commit(using=kwargs.get('using') or router.db_for_write(type(self), instance=self)):
			return super().save(*args, **kwargs)


class ApiCredential(models.Model):
	"""An API key for an external OSINT/recon service (Shodan, Censys, ...), scoped to one organization or
	one project. Fed into bbot at discovery time (see cveFeed.api_credentials) so its passive modules for
	that service activate; a project's own key overrides its organization's for the same service.

	Exactly one of org/project is set. Both are nullable FKs, and Postgres never treats two NULLs as equal,
	so unique_together on (org, service) and (project, service) each only constrains the rows that actually
	use that column, which is what lets many projects each hold their own row for the same service.
	"""
	org = models.ForeignKey(Org, on_delete=models.CASCADE, null=True, blank=True, related_name='api_credentials')
	project = models.ForeignKey(Project, on_delete=models.CASCADE, null=True, blank=True, related_name='api_credentials')
	service = models.CharField(max_length=40)  # a key in cveFeed.api_credentials.SERVICES
	value = EncryptedJSONField(default=dict)  # e.g. {"api_key": "..."} or {"api_id": "...", "api_secret": "..."}
	created_at = models.DateTimeField(auto_now_add=True)
	updated_at = models.DateTimeField(auto_now=True)

	class Meta:
		constraints = [
			models.CheckConstraint(
				condition=(models.Q(org__isnull=False, project__isnull=True) | models.Q(org__isnull=True, project__isnull=False)),
				name='apicredential_exactly_one_scope'),
		]
		unique_together = [('org', 'service'), ('project', 'service')]

	def __str__(self):
		return f'{self.service} for {self.org or self.project}'
