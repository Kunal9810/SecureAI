# SecureAI Code Analyzer — Backend Codebase Catalog

Complete catalog of all functions, classes, and methods across 95 Python files in `backend/app/`.

---

## 1. `app/main.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `lifespan(app: FastAPI)` | `app` | Async context manager for app startup/shutdown lifecycle |
| `_periodic_cleanup()` | — | Inner function for periodic cleanup task |
| `_periodic_metrics()` | — | Inner function for metrics gauge updates |

---

## 2. `app/api/scans.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_get_session_manager(request: Request)` | `request` | Get ScanSessionManager from app state |
| `start_scan(request_body, http_request, user, db)` | `ScanStartRequest, Request, user, db` | POST /scan/start — start new security scan |
| `start_upload_scan(http_request, files, config, user, db)` | `Request, files, config, user, db` | POST /scan/upload — start scan with uploaded files |
| `get_status(scan_id: UUID, user, db)` | `scan_id, user, db` | GET /scan/status/{id} — get scan progress/status |
| `get_result(scan_id: UUID, user, db)` | `scan_id, user, db` | GET /scan/result/{id} — get scan results with vulns |
| `get_report(scan_id: UUID, user, db)` | `scan_id, user, db` | GET /scan/report/{id} — get structured scan report |
| `compare_scans(scan_id_1, scan_id_2, user, db)` | `id1, id2, user, db` | GET /scan/compare/{id1}/{id2} — compare two scans |
| `get_history(user, db)` | `user, db` | GET /scan/history — get user's scan history |
| `delete_scan(scan_id, user, db)` | `scan_id, user, db` | DELETE /scan/{id} — delete a scan |
| `cancel_scan(scan_id, request, user, db)` | `scan_id, request, user, db` | POST /scan/{id}/cancel — cancel running scan |

---

## 3. `app/api/auth.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ProfileUpdateRequest(BaseModel)` | `name: str` | Pydantic model for profile update |
| `_cookie_secure() -> bool` | — | Return True if cookies should have Secure flag |
| `google_login_redirect()` | — | GET /auth/google — redirect to Google OAuth |
| `google_callback(request, code, error, db)` | `request, code, error, db` | GET /auth/google/callback — handle Google OAuth callback |
| `google_login_token(body, response, db)` | `GoogleAuthRequest, response, db` | POST /auth/google — legacy ID token flow |
| `github_login_redirect()` | — | GET /auth/github — redirect to GitHub OAuth |
| `github_callback(request, code, error, db)` | `request, code, error, db` | GET /auth/github/callback — handle GitHub OAuth callback |
| `github_login_post(body, response, db)` | `GitHubAuthRequest, response, db` | POST /auth/github — legacy POST flow |
| `get_me(user)` | `user` | GET /auth/me — get current authenticated user |
| `logout(request, response, user, db)` | `request, response, user, db` | POST /auth/logout — revoke tokens and clear cookies |
| `refresh_access_token(request, response, db, refresh_token)` | `request, response, db, token` | POST /auth/refresh — refresh access token |
| `update_profile(body, user, db)` | `ProfileUpdateRequest, user, db` | PUT /auth/user/update — update user profile |
| `get_user_stats(user, db)` | `user, db` | GET /auth/user/stats — return user statistics |

---

## 4. `app/api/repos.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `list_repos(user)` | `user` | GET /repos — list user's GitHub repositories |

---

## 5. `app/api/metrics.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `prometheus_metrics()` | — | GET /metrics — Prometheus-compatible metrics endpoint |

---

## 6. `app/api/usage.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `usage_quota(user, db)` | `user, db` | GET /usage — current daily quota status |
| `usage_summary(user, db)` | `user, db` | GET /usage/summary — current usage vs tier limits |
| `usage_current(user, db)` | `user, db` | GET /usage/current — current period usage |
| `cost_estimate(user, file_count, total_size_bytes, scan_mode)` | `user, file_count, size, mode` | GET /usage/cost-estimate — pre-scan cost estimate |
| `usage_history(months, user, db)` | `months, user, db` | GET /usage/history — monthly usage history |
| `get_tier_plans()` | — | GET /usage/tiers — return all tier plan configs |
| `_format_bytes(b: int) -> str` | `b` | Human-readable byte size helper |

---

## 7. `app/api/cicd.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_get_session_manager(request)` | `request` | Get ScanSessionManager from app state |
| `connect_repository(body, request, user, db)` | `body, request, user, db` | POST /cicd/repositories — connect GitHub repo |
| `list_repositories(user, db)` | `user, db` | GET /cicd/repositories — list connected repos |
| `disconnect_repository(repo_id, user, db)` | `repo_id, user, db` | DELETE /cicd/repositories/{id} — disconnect repo |
| `get_vulnerability_timeline(repo_id, user, db)` | `repo_id, user, db` | GET /cicd/repositories/{id}/timeline — vuln trend |
| `get_delta_report(scan_id, user, db)` | `scan_id, user, db` | GET /cicd/delta/{id} — vulnerability delta report |
| `trigger_manual_scan(repo_id, body, request, user, db)` | `repo_id, body, request, user, db` | POST /cicd/repositories/{id}/scan — manual trigger |
| `get_baseline(repo_id, user, db)` | `repo_id, user, db` | GET /cicd/repositories/{id}/baseline — get baseline |

---

## 8. `app/api/compliance.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `compliance_status(user, db)` | `user, db` | GET /compliance/status — SOC2 readiness report |
| `get_audit_log(start, end, event_type, category, limit, offset, user, db)` | `...filters, user, db` | GET /compliance/audit-log — query audit log |
| `verify_audit_chain(limit, user, db)` | `limit, user, db` | POST /compliance/audit-verify — verify hash-chain |
| `gdpr_delete(user, db)` | `user, db` | POST /compliance/gdpr/delete-my-data — GDPR erasure |
| `gdpr_export(user, db)` | `user, db` | GET /compliance/gdpr/export-my-data — GDPR export |

---

## 9. `app/api/webhooks.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `github_webhook(request, db)` | `request, db` | POST /webhooks/github — GitHub webhook receiver |

---

## 10. `app/api/file_viewer.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_sanitize_filename(name: str) -> str` | `name` | Strip path traversal attempts from filename |
| `get_file_for_vulnerability(scan_id, file_name, detection_id, user, db)` | `scan_id, file_name, detection_id, user, db` | GET /scans/{id}/file — retrieve source file with vuln context |
| `_get_file_content(db, scan_id, file_name, scan)` | `db, scan_id, file_name, scan` | Retrieve file content from scan chunks or artifacts |

---

## 11. `app/auth/jwt_handler.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `create_access_token(user_id, email, role) -> str` | `user_id, email, role` | Create JWT access token with JTI |
| `create_refresh_token(user_id) -> str` | `user_id` | Create JWT refresh token |
| `decode_token(token: str) -> dict` | `token` | Decode and validate JWT token |
| `is_token_revoked(jti, db) -> bool` | `jti, db` | Check if token JTI is blacklisted |
| `revoke_token(jti, user_id, token_type, expires_at, db)` | `jti, user_id, type, expires_at, db` | Add token JTI to blacklist |
| `get_current_user(request, credentials, db) -> User` | `request, credentials, db` | FastAPI dependency for authenticated user |

---

## 12. `app/auth/oauth_github.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `build_github_auth_url() -> str` | — | Build GitHub OAuth authorization URL |
| `exchange_github_code(code) -> dict` | `code` | Exchange auth code for GitHub access token |
| `get_github_user_info(access_token) -> dict` | `access_token` | Fetch GitHub user profile |
| `get_or_create_github_user(db, user_info, access_token) -> User` | `db, user_info, access_token` | Find/create user, store encrypted token |
| `fetch_github_repos(user) -> List[dict]` | `user` | Fetch user's GitHub repositories |
| `fetch_repo_tree(user, repo_full_name, branch) -> List[dict]` | `user, repo, branch` | Fetch repository file tree |
| `fetch_file_content(user, repo_full_name, file_path, branch) -> str` | `user, repo, path, branch` | Download single file from GitHub |

---

## 13. `app/auth/oauth_google.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `build_google_auth_url() -> str` | — | Build Google OAuth authorization URL |
| `exchange_google_code(code) -> dict` | `code` | Exchange auth code for Google tokens |
| `get_google_user_info(access_token) -> dict` | `access_token` | Fetch Google user profile |
| `verify_google_token(id_token) -> dict` | `id_token` | Verify Google OAuth ID token (legacy) |
| `get_or_create_google_user(db, user_info) -> User` | `db, user_info` | Find/create user from Google OAuth |

---

## 14. `app/auth/permissions.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class Permission(str, Enum)` | — | Granular permission tokens (9 permissions) |
| `ROLE_PERMISSIONS: dict` | — | Role → Permission mapping |
| `_get_user_permissions(role) -> Set[Permission]` | `role` | Get permissions for a role |
| `require_permission(*perms)` | `*perms` | FastAPI dependency factory for permission checks |

---

## 15. `app/auth/admin.py`
**Empty file.**

---

## 16. `app/middleware/rate_limiter.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class PerUserRateLimiter` | — | Sliding-window rate limiter keyed by (user_id, endpoint_group) |
| `..__init__(self)` | — | Initialize rate limiter |
| `.._match_group(self, path)` | `path` | Match request path to endpoint group |
| `.._get_limit(self, group)` | `group` | Get (max_requests, window_seconds) for a group |
| `..check(self, user_id, path)` | `user_id, path` | Check rate limit, raises 429 if exceeded |
| `..cleanup(self)` | — | Remove empty windows to prevent memory leak |

---

## 17. `app/middleware/tier_limits.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `TIER_LIMITS: Dict` | — | Tier configuration (free/pro/enterprise) |
| `_get_tier_limits(tier) -> Dict` | `tier` | Get limits for a tier |
| `enforce_scan_limits(user, db)` | `user, db` | Check/increment daily scan counter (429 on limit) |
| `get_max_files(tier) -> int` | `tier` | Max files per scan for a tier |
| `get_max_repo_size_mb(tier) -> int` | `tier` | Max repo size for a tier |
| `get_ai_tokens_per_day(tier) -> int` | `tier` | Daily AI token budget for a tier |
| `get_storage_cap_bytes(tier) -> int` | `tier` | Storage cap for a tier |
| `enforce_ai_token_limits(user, estimated_tokens, db)` | `user, tokens, db` | Check AI token budget (402 on exceed) |
| `enforce_storage_limits(user, estimated_size_bytes, db)` | `user, size, db` | Check storage cap (402 on exceed) |

---

## 18. `app/middleware/security_headers.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class SecurityHeadersMiddleware(BaseHTTPMiddleware)` | — | Inject security headers and log mutations |
| `..__init__(self, app, csp_policy)` | `app, csp_policy` | Initialize with CSP policy |
| `..dispatch(self, request, call_next)` | `request, call_next` | Add CSP, X-Content-Type-Options, HSTS, etc. |

---

## 19. `app/middleware/request_size_limit.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class RequestSizeLimitMiddleware(BaseHTTPMiddleware)` | — | Reject requests exceeding max body size |
| `..__init__(self, app, max_body_bytes)` | `app, max_body_bytes` | Initialize with size limit |
| `..dispatch(self, request, call_next)` | `request, call_next` | Check Content-Length, return 413 |

---

## 20. `app/middleware/tenant_context.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `set_current_user_id(user_id)` | `user_id` | Set authenticated user ID in contextvars |
| `get_current_user_id() -> Optional[str]` | — | Get authenticated user ID from context |
| `clear_current_user_id()` | — | Clear user ID context |

---

## 21. `app/middleware/abuse_detector.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class AbuseDetector` | — | Detect rapid scan starts and auth failures |
| `..__init__(self)` | — | Initialize tracking dicts |
| `..record_scan_start(self, user_id)` | `user_id` | Record scan start for a user |
| `..record_auth_failure(self, ip_address)` | `ip_address` | Record auth failure for an IP |
| `..is_suspicious_scan_rate(self, user_id) -> bool` | `user_id` | Check for high scan start rate |
| `..is_suspicious_auth_rate(self, ip_address) -> bool` | `ip_address` | Check for high auth failure rate |
| `.._prune(window, now, max_age)` | `window, now, max_age` | Static: remove old entries |
| `..cleanup(self)` | — | Remove empty tracking entries |

---

## 22. `app/middleware/quota.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_resolve_tier(user) -> str` | `user` | Normalize tier to string |
| `_ensure_daily_reset(user, db)` | `user, db` | Reset daily counters if day changed |
| `check_scan_quota(user, db) -> User` | `user, db` | FastAPI dependency: reject 429 if daily scans exhausted |
| `check_token_quota(user, db) -> User` | `user, db` | FastAPI dependency: reject 429 if daily tokens exhausted |

---

## 23. `app/middleware/saturation_guard.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class SaturationGuardMiddleware(BaseHTTPMiddleware)` | — | Returns 503 when system is saturated |
| `..dispatch(self, request, call_next)` | `request, call_next` | Check memory, active scans, queue depth |

---

## 24. `app/middleware/schema_error.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_is_schema_error(exc) -> bool` | `exc` | Check if exception is schema-related DB error |
| `class SchemaErrorMiddleware(BaseHTTPMiddleware)` | — | Intercept schema-mismatch errors → 503 |
| `..dispatch(self, request, call_next)` | `request, call_next` | Catch schema errors, return safe 503 |

---

## 25. `app/models/user.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class UserRole(str, Enum)` | — | User roles (USER) |
| `class UserStatus(str, Enum)` | — | User statuses (ACTIVE, SUSPENDED, DELETED) |
| `class UserTier(str, Enum)` | — | User tiers (FREE, PRO, ENTERPRISE) |
| `class User(Base, SafeColumnMixin)` | — | User ORM model |

---

## 26. `app/models/scan.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanStatus(str, Enum)` | — | 15 scan statuses (PENDING → CANCELLED) |
| `class Scan(Base)` | — | Scan ORM model |

---

## 27. `app/models/vulnerability.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class Vulnerability(Base)` | — | Vulnerability ORM model |

---

## 28. `app/models/audit_log.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class AuditLog(Base)` | — | Audit log ORM with hash-chain integrity |

---

## 29. `app/models/cicd.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanMode(str, Enum)` | — | Scan modes (FULL, DIFF, FILE_ONLY) |
| `class WebhookDelivery(Base)` | — | Tracks processed webhook delivery IDs |
| `class Repository(Base)` | — | GitHub repository connected for CI/CD |
| `class Commit(Base)` | — | Git commit associated with a scan |
| `class BaselineFinding(Base)` | — | Vulnerability fingerprint in baseline |
| `class VulnerabilityDelta(Base)` | — | Delta between scan findings and baseline |

---

## 30. `app/models/scan_history.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanHistory(Base)` | — | Per-scan resource consumption tracking |

---

## 31. `app/models/scan_session.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanSessionRecord(Base)` | — | Orchestration metadata for a scan session |
| `class ScanProgress(Base)` | — | Real-time progress tracking (DB-persisted) |
| `class ScanFile(Base)` | — | Per-file tracking within a scan |

---

## 32. `app/models/chunk.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanChunk(Base)` | — | Scan chunk ORM (file_name, chunk_content) |

---

## 33. `app/models/token_blacklist.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class TokenBlacklist(Base)` | — | JWT token revocation via jti blacklist |

---

## 34. `app/services/scan_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `get_scan_progress(scan_id) -> dict` | `scan_id` | Get in-memory progress for a scan |
| `update_scan_progress(scan_id, **kwargs)` | `scan_id, **kwargs` | Update in-memory scan progress |
| `cancel_scan(scan_id)` | `scan_id` | Mark scan as cancelled |
| `run_scan(db, scan, files, depth, use_ai) -> Scan` | `db, scan, files, depth, use_ai` | Execute full scan pipeline (legacy) |

---

## 35. `app/services/user_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `sync_user_after_oauth(db, *, email, name, provider, ...) -> User` | `db, **kwargs` | Find/create user after OAuth login |
| `get_user_by_id(db, user_id) -> User | None` | `db, user_id` | Fetch user by UUID |

---

## 36. `app/services/audit_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `mask_email(email) -> str` | `email` | Mask email PII |
| `mask_ip(ip) -> str` | `ip` | Mask IP address PII |
| `_mask_pii(detail) -> Dict` | `detail` | Deep-mask PII fields in a dict |
| `class AuditService` | — | Write structured audit events |
| `..log(db, event_type, event_category, user_id, detail, ip_address, user_agent)` | `...` | Record audit event to DB + logs (static) |
| `..log_no_db(event_type, event_category, user_id, detail, ip_address)` | `...` | Log audit to structlog only (static) |

---

## 37. `app/services/audit_chain.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class AuditChain` | — | Immutable hash-chain audit log for SOC2 |
| `..compute_hash(prev_hash, event_type, timestamp, detail_json) -> str` | `...` | Deterministic SHA-256 hash (static) |
| `.._get_last_hash(db) -> str` | `db` | Get last chain entry's hash (classmethod) |
| `..append(db, event_type, event_category, user_id, detail, ip, ua)` | `...` | Create hash-chained audit entry (classmethod) |
| `..verify_chain(db, start_id, limit) -> Dict` | `db, start_id, limit` | Walk chain and verify integrity (classmethod) |

---

## 38. `app/services/baseline_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_normalize_line_range(line_reference) -> int` | `line_reference` | Normalize line number to bucket range |
| `compute_detection_id(file_path, rule_id, line_reference, severity) -> str` | `...` | Deterministic SHA-256 fingerprint for a vuln |
| `store_baseline(db, repo_id, scan_id, vulnerabilities, commit_sha) -> int` | `...` | Store/update baseline findings (upsert) |
| `get_active_baseline(db, repo_id) -> List[BaselineFinding]` | `db, repo_id` | Get active baseline findings (cached) |
| `get_active_baseline_map(db, repo_id) -> Dict` | `db, repo_id` | Get baseline as detection_id → metadata map |
| `get_baseline_summary(db, repo_id) -> dict` | `db, repo_id` | Baseline summary stats |
| `prune_old_baselines(db, repo_id, keep_count) -> int` | `db, repo_id, keep_count` | Prune inactive baseline findings |

---

## 39. `app/services/cache_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class AsyncLRUCache` | — | TTL-based LRU cache for async contexts |
| `..__init__(self, maxsize, ttl_seconds, name)` | `maxsize, ttl, name` | Initialize cache |
| `..get(self, key) -> Optional[Any]` | `key` | Get from cache (None on miss/expiry) |
| `..set(self, key, value)` | `key, value` | Store with TTL |
| `..invalidate(self, key)` | `key` | Remove specific key |
| `..clear(self)` | — | Flush entire cache |
| `..stats -> dict` | — | Cache hit/miss statistics (property) |
| `baseline_cache` | — | Pre-built cache (100 entries, 5 min TTL) |
| `settings_cache` | — | Pre-built cache (1 entry, 1 min TTL) |

---

## 40. `app/services/circuit_breaker.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class CircuitState(str, Enum)` | — | States: CLOSED, OPEN, HALF_OPEN |
| `class CircuitBreakerOpen(Exception)` | — | Raised when circuit is open |
| `class CircuitBreaker` | — | Async circuit breaker with half-open probing |
| `..__init__(self, name, failure_threshold, recovery_timeout, half_open_max_calls)` | `...` | Initialize breaker |
| `..state -> CircuitState` | — | Current state with auto-transition (property) |
| `..failure_count -> int` | — | Failure count (property) |
| `..is_available -> bool` | — | Whether breaker allows calls (property) |
| `..execute(self, func, *args, **kwargs)` | `func, *a, **kw` | Execute function through breaker |
| `.._record_success(self)` | — | Internal: record success |
| `.._record_failure(self)` | — | Internal: record failure |
| `..reset(self)` | — | Force-reset to closed |
| `github_api_breaker` | — | Pre-configured for GitHub API |
| `ai_provider_breaker` | — | Pre-configured for AI providers |

---

## 41. `app/services/cost_estimator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `estimate_scan_cost(file_count, total_size_bytes, languages, scan_mode, tier, ai_tokens_already_used) -> Dict` | `...` | Pre-scan AI token usage and duration estimate |
| `check_budget_before_scan(user, estimated_tokens)` | `user, tokens` | Raise 402 if user would exceed daily budget |

---

## 42. `app/services/data_retention.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class DataRetentionService` | — | GDPR data lifecycle operations |
| `..delete_user_data(db, user_id) -> Dict` | `db, user_id` | GDPR right-to-be-forgotten (static) |
| `..export_user_data(db, user_id) -> Dict` | `db, user_id` | GDPR data portability export (static) |
| `..apply_retention_policy(db, retention_days) -> Dict` | `db, days` | Purge data older than retention period (static) |

---

## 43. `app/services/delta_engine.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class DeltaFinding` | — | Dataclass for a single delta finding |
| `class DeltaResult` | — | Structured delta result |
| `..new_count / fixed_count / unchanged_count` | — | Count properties |
| `..to_dict(self) -> dict` | — | Serialize to dict |
| `compute_delta(current_vulnerabilities, baseline_findings) -> DeltaResult` | `current, baseline` | Compare current vs baseline using detection_id |
| `store_delta(db, scan_id, baseline_scan_id, delta) -> VulnerabilityDelta` | `db, ids, delta` | Persist computed delta to DB |

---

## 44. `app/services/diff_detector.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class DiffDetectionError(Exception)` | — | Diff detection failure |
| `class DiffResult` | — | Structured result dataclass |
| `_create_app_jwt(app_id, private_key_pem) -> str` | `app_id, key` | Create GitHub App JWT |
| `get_installation_token(app_id, private_key_pem, installation_id, api_base) -> str` | `...` | Exchange App JWT for installation token |
| `_is_binary(filename) -> bool` | `filename` | Check for binary extension |
| `_filter_scannable(raw_files) -> List[dict]` | `raw_files` | Filter to scannable files |
| `_fetch_compare(token, repo, base_sha, head_sha, api_base, timeout) -> List[dict]` | `...` | GitHub compare API |
| `_fetch_pr_files(token, repo, pr_number, api_base, timeout, max_files)` | `...` | GitHub PR files API |
| `detect_changed_files(...)` | `...` | Detect changed files between commits/PR |

---

## 45. `app/services/distributed_lock.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class LockBackend(ABC)` | — | Abstract lock interface (acquire, release, extend) |
| `class MemoryLockBackend(LockBackend)` | — | In-memory asyncio.Lock per key |
| `class RedisLockBackend(LockBackend)` | — | Redis SET NX EX distributed lock |
| `class DistributedLock` | — | Async context manager wrapper with retry |
| `create_lock_backend(settings) -> LockBackend` | `settings` | Factory for lock backend |

---

## 46. `app/services/github_webhook.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class WebhookError / InvalidSignatureError / ReplayAttackDetected / UnsupportedEventError / RepositoryNotFoundError` | — | Structured exceptions |
| `class WebhookResult` | — | Structured result dataclass |
| `_check_replay(delivery_id, db) -> bool` | `delivery_id, db` | Two-layer replay check (memory + DB) |
| `_record_delivery(delivery_id, event_type, repo_id, db)` | `...` | Persist delivery ID |
| `verify_webhook_signature(payload_body, signature, secret) -> bool` | `body, sig, secret` | HMAC-SHA256 verification |
| `generate_webhook_secret() -> str` | — | Generate cryptographic webhook secret |
| `lookup_repository(db, github_repo_id) -> Optional[Repository]` | `db, id` | Look up active repo |
| `_check_active_scan_exists(db, repository_id, head_commit_sha, pr_number)` | `...` | Idempotent scan guard |
| `_handle_push(db, payload, repo, session_manager) -> WebhookResult` | `...` | Push → full baseline scan |
| `_handle_pull_request(db, payload, repo, session_manager) -> WebhookResult` | `...` | PR → diff scan |
| `process_webhook(*, db, body, event_type, delivery_id, signature, session_manager) -> WebhookResult` | `...` | Main entrypoint |

---

## 47. `app/services/ingestion.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_is_binary_file(content: bytes) -> bool` | `content` | Detect binary via magic bytes |
| `_is_polyglot(content, filename) -> bool` | `content, filename` | Detect binary-disguised source files |
| `_validate_path_safe(filename) -> str` | `filename` | Sanitize filename (path traversal protection) |
| `class IngestedFile` | — | Dataclass for ingested file |
| `_should_ignore(path) -> bool` | `path` | Check if path is in ignored dirs/extensions |
| `_is_code_file(path) -> bool` | `path` | Check if path is a recognized code file |
| `_validate_file(content, filename) -> List[str]` | `content, filename` | Validate file size |
| `ingest_paste(code, filename, language) -> List[IngestedFile]` | `code, filename, language` | Ingest pasted code |
| `ingest_upload(files) -> List[IngestedFile]` | `files` | Ingest uploaded files |
| `ingest_zip(upload) -> List[IngestedFile]` | `upload` | Legacy ZIP ingestion (hardened) |

---

## 48. `app/services/ingestion_v2.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ClassifiedFile` | — | Dataclass with language, priority, category |
| `class RepoIngestionService` | — | Extended ingestion for repo-scale scanning |
| `..__init__(self)` | — | Initialize with cloner, extractor, settings |
| `..ingest_git_clone(self, repo_url, branch, github_token, tag, commit, cancel_event)` | `...` | Clone and ingest repo |
| `..ingest_zip_secure(self, zip_path, cancel_event)` | `zip_path, cancel` | Extract ZIP and ingest |
| `.._walk_directory_streaming(self, root_dir, cancel_event)` | `root, cancel` | Walk directory async |
| `.._read_file(path) -> Optional[str]` | `path` | Read file with binary detection (static) |
| `..classify_and_filter(self, files) -> List[ClassifiedFile]` | `files` | Classify by language/priority/category |
| `.._classify_priority(path) -> tuple` | `path` | Classify file priority (static) |
| `..post_clone_filter(self, root_dir)` | `root_dir` | Remove dependency/build dirs post-clone |
| `..check_extracted_size(self, root_dir) -> float` | `root_dir` | Measure size, abort if over limit |
| `..detect_monorepo(root_dir) -> bool` | `root_dir` | Detect monorepo patterns (static) |

---

## 49. `app/services/metrics.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class Counter` | — | Monotonically increasing counter with labels |
| `..inc(self, labels, value)` | `labels, value` | Increment counter |
| `..get(self, labels) -> float` | `labels` | Get current value |
| `..format(self) -> str` | — | Prometheus text format |
| `class Histogram` | — | Bucketed observation distributions |
| `..observe(self, value, labels)` | `value, labels` | Record observation |
| `..format(self) -> str` | — | Prometheus text format |
| `class Gauge` | — | Point-in-time value gauge |
| `..set(self, value, labels)` | `value, labels` | Set gauge |
| `..inc(self, labels, value)` | `labels, value` | Increment |
| `..dec(self, labels, value)` | `labels, value` | Decrement |
| `..get(self, labels) -> float` | `labels` | Get current value |
| `..format(self) -> str` | — | Prometheus text format |
| `class MetricsCollector` | — | Central registry for all app metrics |
| `..__init__(self)` | — | Register all counters, histograms, gauges |
| `..format_prometheus(self) -> str` | — | Render in Prometheus text format |
| `get_metrics() -> MetricsCollector` | — | Singleton accessor |

---

## 50. `app/services/pr_comment_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_highest_severity(severity_summary) -> str` | `severity_summary` | Determine highest severity |
| `_compute_risk_score(delta) -> float` | `delta` | Compute weighted risk score |
| `format_pr_comment(delta, scan_url) -> str` | `delta, scan_url` | Generate GitHub markdown PR comment |
| `_find_existing_comment(client, token, repo, pr_number, api_base)` | `...` | Find existing bot comment |
| `post_pr_comment(token, repo, pr_number, delta, scan_url) -> Optional[str]` | `...` | Post/update PR comment |

---

## 51. `app/services/scan_insert_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `insert_scan_with_vulnerabilities(db, *, user_id, repo_name, ...) -> Scan` | `db, **kwargs` | Transactional scan + bulk vuln insert |
| `get_scans_for_user(db, user_id, limit, offset) -> List[Scan]` | `db, user_id, limit, offset` | Fetch scans for user |

---

## 52. `app/services/usage_aggregator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_resolve_tier(user) -> str` | `user` | Normalize tier string |
| `get_user_usage_summary(db, user) -> Dict` | `db, user` | Current usage vs tier limits |
| `record_scan_completion(db, user_id, tokens_used, scan_mode, storage_bytes)` | `...` | Increment user counters post-scan |
| `get_monthly_usage_history(db, user_id, months) -> List[Dict]` | `db, user_id, months` | Monthly aggregated usage |

---

## 53. `app/core/config.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class Settings(BaseSettings)` | — | Pydantic settings with 80+ config fields |
| `..validate_jwt_secret(v)` | `v` | Validator for JWT secret |
| `..validate_pplx_key(v)` | `v` | Validator for Perplexity API key |
| `..validate_encryption_key(v)` | `v` | Validator for encryption key |
| `..validate_positive_int(v)` | `v` | Validator for positive integers |
| `..validate_severity(v)` | `v` | Validator for severity levels |
| `..validate_api_base(v)` | `v` | Validator for API base URL |
| `get_settings() -> Settings` | — | LRU-cached singleton |

---

## 54. `app/core/security.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_derive_key(secret) -> bytes` | `secret` | PBKDF2 key derivation |
| `_get_fernet() -> Fernet` | — | Get/create Fernet instance |
| `encrypt_token(token) -> str` | `token` | Encrypt string with Fernet |
| `decrypt_token(encrypted) -> str` | `encrypted` | Decrypt string with Fernet |

---

## 55. `app/core/logging.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `_mask_pii_processor(logger, method_name, event_dict)` | `logger, method, dict` | Structlog processor to mask emails/IPs |
| `setup_logging(debug: bool)` | `debug` | Configure structlog + stdlib logging |
| `get_logger(name)` | `name` | Get structlog bound logger |

---

## 56. `app/core/kms.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class KMSBackend(ABC)` | — | Abstract KMS interface (encrypt, decrypt, rotate_key) |
| `class LocalKMSBackend(KMSBackend)` | — | Fernet-based local KMS |
| `.._build_fernet(secret) -> Fernet` | `secret` | Build Fernet from secret (static) |
| `..encrypt(self, plaintext) -> str` | `plaintext` | Encrypt |
| `..decrypt(self, ciphertext) -> str` | `ciphertext` | Decrypt |
| `..rotate_key(self, new_secret)` | `new_secret` | Rotate encryption key |
| `class AWSKMSBackend(KMSBackend)` | — | AWS KMS stub (raises NotImplementedError) |
| `create_kms_backend(settings) -> KMSBackend` | `settings` | Factory |

---

## 57. `app/db/session.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `engine` | — | Async SQLAlchemy engine (PostgreSQL + SSL + pgBouncer) |
| `async_session_factory` | — | Session factory |
| `get_db() -> AsyncSession` | — | FastAPI dependency with RLS tenant context |
| `verify_db_connection() -> bool` | — | Startup connection test |

---

## 58. `app/db/base.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class Base(DeclarativeBase)` | — | SQLAlchemy declarative base |

---

## 59. `app/db/safe_model.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class SafeColumnMixin` | — | Mixin for graceful handling of missing DB columns |
| `..safe_get(self, column_name, default)` | `column_name, default` | Get column value with safe fallback |

---

## 60. `app/db/schema_validator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class SchemaReport` | — | Dataclass for validation results |
| `..fail(self, error)` | `error` | Record validation failure |
| `..ok(self)` | — | Record validation success |
| `EXPECTED_COLUMNS / EXPECTED_ENUMS / EXPECTED_INDEXES` | — | Ground truth schema definitions |
| `_check_columns(session, report)` | `session, report` | Validate expected columns exist |
| `_check_enums(session, report)` | `session, report` | Validate PostgreSQL enum types exist |
| `_check_indexes(session, report)` | `session, report` | Validate critical indexes exist |
| `_check_alembic_version(session, report)` | `session, report` | Check Alembic migration version |
| `validate_schema(db) -> SchemaReport` | `db` | Run all schema validations |

---

## 61. `app/orchestration/scan_orchestrator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `execute_scan_pipeline(scan_id, session_manager)` | `scan_id, session_manager` | Master pipeline coordinator with overall timeout |
| `_execute_pipeline_inner(scan_id, session_manager)` | `scan_id, session_manager` | Inner pipeline: ingestion → classify → scan → AI → report → CICD |
| `_handle_diff_ingestion(scan, scan_id, db, session_manager, progress, cancel_event, settings, repo_url)` | `...` | Handle diff-mode ingestion (fetch changed files) |
| `_is_cancelled(cancel_event) -> bool` | `cancel_event` | Check if scan was cancelled |

---

## 62. `app/orchestration/session_manager.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `VALID_TRANSITIONS: dict` | — | Valid phase transition map |
| `PHASE_TIMEOUTS: dict` | — | Phase timeout configuration |
| `class ConcurrencyLimitError(Exception)` | — | Per-user concurrency limit reached |
| `class InvalidTransitionError(Exception)` | — | Invalid phase transition |
| `class ScanSession` | — | In-memory state for an active scan session |
| `class ScanSessionManager` | — | Manages scan session lifecycle with concurrency control |
| `..__init__(self, max_per_user, max_global, queue_backend)` | `max_per_user, max_global, queue_backend` | Initialize manager |
| `..start(self, db_factory)` | `db_factory` | Start queue consumer (app startup) |
| `..shutdown(self)` | — | Shutdown gracefully, cancel all sessions |
| `..enqueue_scan(self, db, scan_id, user_id, is_paid, source_type, repo_url, branch) -> dict` | `...` | Enqueue a scan for processing |
| `..transition(self, scan_id, new_phase, db)` | `scan_id, phase, db` | Transition scan to new phase with validation |
| `..cancel(self, scan_id, db) -> bool` | `scan_id, db` | Cancel a scan |
| `..is_cancelled(self, scan_id) -> bool` | `scan_id` | Check if scan has been cancelled |
| `..get_cancel_event(self, scan_id) -> Optional[Event]` | `scan_id` | Get cancel event for a session |
| `..check_phase_timeout(self, scan_id) -> bool` | `scan_id` | Check if current phase exceeded timeout |
| `.._release_session(self, scan_id)` | `scan_id` | Release session and update tracking |
| `..complete_session(self, scan_id, db, status, error_message)` | `...` | Mark session complete or failed |
| `.._queue_consumer(self)` | — | Background task processing scan queue |

---

## 63. `app/orchestration/chunk_dispatcher.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanBatch` | — | A batch of files to scan together |
| `class ChunkDispatcher` | — | Dispatches files into optimized scan batches |
| `..__init__(self, batch_max_size_mb, batch_max_files)` | `size, files` | Initialize with limits |
| `..create_batches(self, files) -> List[ScanBatch]` | `files` | Create language-aware scan batches |

---

## 64. `app/orchestration/parallel_controller.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `get_scan_progress(scan_id) -> Optional[dict]` | `scan_id` | Read in-memory scan progress |
| `set_scan_progress(scan_id, data)` | `scan_id, data` | Update in-memory scan progress |
| `clear_scan_progress(scan_id)` | `scan_id` | Remove finished scan from progress store |
| `class ScanCancelledError(Exception)` | — | Scan cancelled during processing |
| `class MemoryLimitExceeded(Exception)` | — | Process RSS exceeds hard memory limit |
| `_get_process_rss_mb() -> float` | — | Get current process RSS in MB |
| `class _FileTask` | — | Single file-scan unit of work |
| `_is_likely_binary(content, sample_size) -> bool` | `content, sample_size` | Quick binary detection heuristic |
| `class ParallelScanController` | — | Worker-pool scan controller with backpressure |
| `..__init__(self, per_file_timeout, memory_threshold, max_inflight)` | `timeout, threshold, inflight` | Initialize controller |
| `.._compute_worker_count(total_files, total_size) -> int` | `files, size` | Compute optimal worker count (static) |
| `.._health_snapshot(self) -> dict` | — | Get worker health counters |
| `..get_profiler(self)` | — | Return merged RuleProfiler after scan |
| `.._get_memory_pct() -> float` | — | Get system memory usage % (static) |
| `.._check_memory_pressure(self, scan_id)` | `scan_id` | Pause on high memory; abort on hard limit |
| `.._update_progress(self, scan_id, *, total, scanned, skipped, errored, current_file, status)` | `...` | Update in-memory progress |
| `.._create_executor(max_workers) -> ProcessPoolExecutor` | `max_workers` | Create fresh ProcessPoolExecutor (static) |
| `..scan_batches(self, batches, cancel_event, progress_callback, scan_id)` | `...` | Main: scan batches yielding (findings, progress) |

---

## 65. `app/orchestration/progress_tracker.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanProgressTracker` | — | DB-persisted real-time scan progress |
| `..__init__(self, scan_id)` | `scan_id` | Initialize tracker |
| `.._estimate_eta(self, files_scanned, total_files) -> float` | `scanned, total` | ETA via weighted moving average |
| `..update(self, db, phase, percent, current_file, live_vuln_count, files_scanned, total_files, eta_seconds)` | `...` | Update progress in DB |
| `..get_progress(db, scan_id) -> Dict` | `db, scan_id` | Get current progress (static) |

---

## 66. `app/orchestration/report_aggregator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanReport` | — | Structured scan report dataclass |
| `..to_dict(self) -> Dict` | — | Serialize to dict |
| `class ReportAggregator` | — | Generates structured reports and comparisons |
| `..generate_report(self, findings, total_files) -> ScanReport` | `findings, total_files` | Generate comprehensive scan report |
| `.._extract_cwe(finding) -> Optional[str]` | `finding` | Extract CWE from a finding (static) |
| `.._compute_clustering_summary(aggregated) -> Dict` | `aggregated` | Build clustering summary (static) |
| `.._generate_executive_summary(total_files, total_findings, sev_dist, score, grade) -> str` | `...` | Human-readable executive summary (static) |

---

## 67. `app/orchestration/git_cloner.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class GitCloneError(Exception)` | — | Git clone failure |
| `class GitCloneSizeError(GitCloneError)` | — | Cloned repo exceeds size limit |
| `class GitCloneTimeoutError(GitCloneError)` | — | Clone exceeds timeout |
| `class SecureGitCloner` | — | Secure Git cloner with hardened defaults + commit cache |
| `..__init__(self, timeout, max_size_mb, temp_dir, cache_dir)` | `timeout, size, temp, cache` | Initialize cloner |
| `.._safe_repo_name(url) -> str` | `url` | Extract owner/repo for safe logging (static) |
| `.._inject_token(url, token) -> str` | `url, token` | Inject auth token into HTTPS URL (static) |
| `.._sanitize_error(message, token) -> str` | `message, token` | Remove tokens from error messages (static) |
| `.._get_dir_size(path) -> int` | `path` | Calculate directory size in bytes (static) |
| `.._cache_path(self, url, commit) -> Optional[str]` | `url, commit` | Build cache directory path |
| `..clone(self, repo_url, branch, github_token, tag, commit) -> str` | `...` | Clone repo securely (with caching) |

---

## 68. `app/orchestration/repo_pre_analyzer.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class PrecheckResult` | — | Structured result of repository pre-analysis |
| `parse_github_url(url) -> Tuple[str, str]` | `url` | Extract (owner, repo) from GitHub URL |
| `_build_headers(token) -> Dict` | `token` | Build GitHub API request headers |
| `_is_rate_limited(resp) -> bool` | `resp` | Check if GitHub returned rate-limit response |
| `_empty_result(owner, repo, warning) -> PrecheckResult` | `owner, repo, warning` | Return best-effort empty result |
| `precheck_repository(owner, repo, token, max_size_mb, max_files) -> PrecheckResult` | `...` | Fetch repo metadata (advisory, never raises) |

---

## 69. `app/orchestration/zip_extractor.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ZipExtractionError(Exception)` | — | Extraction failure |
| `class ZipSlipError(ZipExtractionError)` | — | Path traversal attempt |
| `class ZipBombError(ZipExtractionError)` | — | Zip bomb detected |
| `class ZipExtractor` | — | Secure ZIP extractor with comprehensive validation |
| `..__init__(self, max_extracted_size_mb, max_file_count, max_compression_ratio, temp_dir)` | `...` | Initialize extractor |
| `.._validate_zip_preflight(self, zf)` | `zf` | Pre-flight validation before extraction |
| `.._validate_path(self, extract_dir, entry_path) -> str` | `dir, path` | Validate path to prevent zip-slip |
| `.._extract_streaming(self, zf, extract_dir) -> int` | `zf, dir` | Stream extract with per-file/dir/binary filtering |
| `..extract(self, zip_path) -> str` | `zip_path` | Extract ZIP file securely |

---

## 70. `app/orchestration/zip_guard.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `validate_zip_entry(entry_name) -> bool` | `entry_name` | Validate ZIP entry path (reject absolute/traversal) |

---

## 71. `app/orchestration/cleanup_service.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class CleanupService` | — | Temp dir cleanup, stale scan recovery, data retention |
| `..__init__(self, temp_dir, data_retention_days, stale_timeout, cleanup_interval_hours)` | `...` | Initialize service |
| `..remove_temp_directory(self, path)` | `path` | Safely remove a temp scan directory |
| `..purge_old_scans(self, db) -> int` | `db` | Delete scans older than retention period |
| `..clear_processed_chunks(self, db, scan_id) -> int` | `db, scan_id` | Null out chunk content after processing |
| `..recover_stale_scans(self, db) -> int` | `db` | Mark stuck scans as FAILED |
| `..recover_stuck_scans_on_startup(self, db) -> int` | `db` | Mark non-terminal scans as FAILED on startup |
| `..detect_orphan_sessions(self, db) -> int` | `db` | Delete orphaned ScanSessionRecords |
| `..cleanup_orphaned_temp_dirs(self) -> int` | — | Remove temp dirs older than 2 hours |
| `..run_periodic_cleanup(self, db_factory)` | `db_factory` | Run all cleanup tasks periodically |

---

## 72. `app/orchestration/scan_diagnostics.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `event_loop_watchdog(scan_id, interval, warn_threshold_ms)` | `scan_id, interval, threshold` | Async event loop latency monitor |
| `memory_monitor(scan_id, interval)` | `scan_id, interval` | Periodic memory usage logger |
| `dump_all_thread_stacks(scan_id) -> str` | `scan_id` | Capture stack traces of ALL threads |
| `class ScanProgressWatchdog` | — | Monitors scan progress, triggers diagnostics on stall |
| `..__init__(self, scan_id, stall_threshold_s)` | `scan_id, threshold` | Initialize watchdog |
| `..file_started(self, file_name, file_idx, total)` | `file, idx, total` | Called when file begins scanning |
| `..file_completed(self, file_name, elapsed_ms, findings)` | `file, ms, findings` | Called when file finishes scanning |
| `..file_failed(self, file_name, error, elapsed_ms)` | `file, error, ms` | Called when file scan fails/times out |
| `..update_executor_state(self, active, completed, pending)` | `active, completed, pending` | Log executor state |
| `..seconds_since_progress(self) -> float` | — | Time since last progress |
| `..check_stall(self) -> bool` | — | Check if scan has stalled |
| `progress_watchdog_loop(watchdog, interval)` | `watchdog, interval` | Background task that checks for stalls |
| `_worker_heartbeat_thread(interval)` | `interval` | Daemon thread heartbeat in worker process |
| `start_worker_heartbeat(interval)` | `interval` | Start heartbeat daemon thread |

---

## 73. `app/orchestration/ai_validation_queue.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class CircuitBreaker` | — | Simple circuit breaker for AI endpoints |
| `..__init__(self, failure_threshold, recovery_timeout)` | `threshold, timeout` | Initialize |
| `..is_open -> bool` | — | Whether circuit is open (property) |
| `..record_success(self)` | — | Record successful call |
| `..record_failure(self)` | — | Record failed call |
| `class AIValidationQueue` | — | AI validation with circuit breakers and budgets |
| `..__init__(self, max_concurrent, max_validations, max_tokens, max_retries)` | `...` | Initialize queue |
| `.._get_circuit_breaker(self, provider) -> CircuitBreaker` | `provider` | Get/create circuit breaker for provider |
| `..validate_findings(self, findings, cancel_event, progress_callback) -> list` | `findings, cancel, callback` | Validate findings with overall timeout |
| `.._do_validate_findings(self, findings, cancel_event, progress_callback) -> list` | `...` | Inner: priority-ordered AI validation with retry |

---

## 74. `app/scanner/rule_engine.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class RuleFinding` | — | Dataclass for a rule-engine finding |
| `RULES: List[Dict]` | — | 19 security rule definitions (SQL injection → SSRF) |
| `scan_chunk(content, file_name) -> List[RuleFinding]` | `content, file_name` | Scan a code chunk against all rules |
| `scan_all_chunks(chunks) -> List[RuleFinding]` | `chunks` | Run rule engine across all chunks |

---

## 75. `app/scanner/risk_engine.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `calculate_security_score(findings, total_files) -> float` | `findings, total_files` | Score 0–100 using exponential decay |
| `calculate_grade(score) -> str` | `score` | Map score to letter grade (A–F) |
| `calculate_severity_distribution(findings) -> Dict[str, int]` | `findings` | Return counts per severity level |
| `generate_posture_summary(score, grade, dist) -> str` | `score, grade, dist` | Human-readable risk posture summary |
| `assess_risk(findings, total_files) -> Dict` | `findings, total_files` | Full risk assessment pipeline |

---

## 76. `app/scanner/chunk_engine.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class CodeChunk` | — | Dataclass for a semantic code chunk |
| `estimate_tokens(text) -> int` | `text` | Rough token estimate (~4 chars/token) |
| `_split_by_pattern(content, patterns) -> List[str]` | `content, patterns` | Split content by regex patterns |
| `_split_backend(content) -> List[str]` | `content` | Split backend code by function/class defs |
| `_split_frontend(content) -> List[str]` | `content` | Split frontend code by component/function defs |
| `_split_by_tokens(content, max_tokens) -> List[str]` | `content, max_tokens` | Fallback: split by line groups within token limit |
| `chunk_file(file_name, file_path, content, extension) -> List[CodeChunk]` | `...` | Split a single file into semantic chunks |
| `chunk_files(files) -> List[CodeChunk]` | `files` | Chunk all ingested files |

---

## 77. `app/scanner/aggregator.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `deduplicate_findings(findings) -> List[RuleFinding]` | `findings` | Remove duplicates (same rule, file, line) |
| `group_by_file(findings) -> Dict[str, List]` | `findings` | Group findings by file name |
| `group_by_type(findings) -> Dict[str, List]` | `findings` | Group findings by vulnerability type |
| `calculate_severity_counts(findings) -> Dict[str, int]` | `findings` | Count findings by severity level |
| `remove_noise(findings, min_confidence) -> List[RuleFinding]` | `findings, min_confidence` | Remove low-confidence findings |
| `aggregate_findings(findings) -> List[RuleFinding]` | `findings` | Full pipeline: dedup → noise removal → sort |

---

## 78. `app/queue/base.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanTask` | — | Serializable scan task for queue transport |
| `..to_json(self) -> str` | — | Serialize to JSON for Redis |
| `..from_json(cls, data) -> ScanTask` | `data` | Deserialize from JSON (classmethod) |
| `..__lt__(self, other) -> bool` | `other` | Priority comparison for PriorityQueue |
| `class QueueBackend(ABC)` | — | Abstract queue interface |
| `..enqueue(self, task) -> int` | `task` | Add task to queue (abstract) |
| `..dequeue(self, timeout) -> Optional[ScanTask]` | `timeout` | Remove highest-priority task (abstract) |
| `..size(self) -> int` | — | Current queue size (abstract) |
| `..peek(self, limit) -> List[ScanTask]` | `limit` | Return tasks without removing (abstract) |
| `..remove(self, scan_id) -> bool` | `scan_id` | Remove specific task by scan_id (abstract) |
| `..shutdown(self)` | — | Clean up resources (abstract) |

---

## 79. `app/queue/factory.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `create_queue_backend(settings) -> QueueBackend` | `settings` | Create queue backend based on config (memory/redis) |

---

## 80. `app/queue/memory_backend.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class MemoryQueueBackend(QueueBackend)` | — | In-memory priority queue via asyncio.PriorityQueue |
| `..__init__(self, maxsize)` | `maxsize` | Initialize queue |
| `..enqueue(self, task) -> int` | `task` | Add task |
| `..dequeue(self, timeout) -> Optional[ScanTask]` | `timeout` | Pop highest-priority task |
| `..size(self) -> int` | — | Current size minus removed |
| `..peek(self, limit) -> List[ScanTask]` | `limit` | Peek at tasks |
| `..remove(self, scan_id) -> bool` | `scan_id` | Mark task for removal |
| `..shutdown(self)` | — | Clear all data |

---

## 81. `app/queue/redis_backend.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class RedisQueueBackend(QueueBackend)` | — | Redis sorted set queue for distributed deployments |
| `..__init__(self, redis_url, queue_key)` | `redis_url, queue_key` | Initialize Redis backend |
| `.._ensure_connection(self)` | — | Lazy connection to Redis |
| `.._score(self, task) -> float` | `task` | Compute sort score for ZADD |
| `..enqueue(self, task) -> int` | `task` | ZADD task to sorted set |
| `..dequeue(self, timeout) -> Optional[ScanTask]` | `timeout` | BZPOPMIN from sorted set |
| `..size(self) -> int` | — | ZCARD on queue key |
| `..peek(self, limit) -> List[ScanTask]` | `limit` | ZRANGE without removing |
| `..remove(self, scan_id) -> bool` | `scan_id` | ZREM task |
| `..shutdown(self)` | — | Close Redis connection |

---

## 82. `app/queue/dead_letter.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class DeadLetterEntry` | — | Failed task with failure metadata |
| `..to_dict(self) -> dict` | — | Serialize to dict |
| `class DeadLetterQueue` | — | In-memory DLQ for permanently failed tasks |
| `..__init__(self, max_size)` | `max_size` | Initialize DLQ |
| `..push(self, task, error, attempts)` | `task, error, attempts` | Add failed task (evicts oldest at capacity) |
| `..list_failed(self, limit) -> List[dict]` | `limit` | List failed tasks, most recent first |
| `..get(self, scan_id) -> Optional[DeadLetterEntry]` | `scan_id` | Get specific dead-letter entry |
| `..remove(self, scan_id) -> Optional[ScanTask]` | `scan_id` | Remove and return task (for retry) |
| `..purge(self, older_than_days) -> int` | `older_than_days` | Remove entries older than N days |
| `..size(self) -> int` | — | Current number of entries |

---

## 83. `app/worker/run.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `main()` | — | Standalone worker CLI entrypoint (async) |

---

## 84. `app/worker/scan_worker.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanWorker` | — | Scan pipeline worker that processes tasks from queue |
| `..__init__(self, queue, db_factory, worker_id, dlq, session_manager)` | `...` | Initialize worker |
| `..worker_id -> str` | — | Worker ID (property) |
| `..active_count -> int` | — | Active task count (property) |
| `..processed_count -> int` | — | Total processed count (property) |
| `..start(self)` | — | Start worker loop and heartbeat |
| `..stop(self)` | — | Gracefully stop worker |
| `.._run_loop(self)` | — | Main worker loop: dequeue and execute |
| `.._execute(self, task)` | `task` | Execute scan task via orchestrator |
| `.._handle_failure(self, task, error)` | `task, error` | Handle failure: retry or dead-letter |
| `.._heartbeat_loop(self)` | — | Periodic heartbeat logging |

---

## 85. `app/schemas/auth.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class GoogleAuthRequest(BaseModel)` | `token: str` | Google OAuth ID token request |
| `class GitHubAuthRequest(BaseModel)` | `code: str` | GitHub OAuth authorization code request |
| `class TokenResponse(BaseModel)` | `access_token, refresh_token, ...` | Token response DTO |
| `class UserResponse(BaseModel)` | `id, email, name, ...` | User profile response DTO |
| `class RefreshTokenRequest(BaseModel)` | `refresh_token: str` | Refresh token request DTO |

---

## 86. `app/schemas/scan.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanDepth(str, Enum)` | — | Scan depth: BASIC, STANDARD, DEEP |
| `class ScanCategoryConfig(BaseModel)` | `backend, frontend, api, config, dependencies` | Category toggle config |
| `class ScanConfigRequest(BaseModel)` | `depth, categories, ai_reasoning, ...` | Scan configuration request |
| `class CodePasteInput(BaseModel)` | `code, language, filename` | Pasted code input |
| `class GitHubRepoInput(BaseModel)` | `repo_full_name, branch` | GitHub repo input |
| `class ScanStartRequest(BaseModel)` | `source_type, config, code_paste, github_repo, ...` | Scan start request |
| `class ScanStatusResponse(BaseModel)` | `id, status, phase, progress_percent, ...` | Scan status response |
| `class ScanResultResponse(BaseModel)` | `id, repo_name, status, counts, score, vulns, ...` | Scan result response |
| `class ScanHistoryItem(BaseModel)` | `id, repo_name, status, counts, score, ...` | Scan history item |
| `class VulnerabilityResponse(BaseModel)` | `id, file_name, type, severity, confidence, ...` | Vulnerability detail response |
| `class ScanReportResponse(BaseModel)` | `score, grade, counts, distributions, summary, ...` | Structured scan report response |
| `class ScanCompareResponse(BaseModel)` | `score_delta, grade_change, vuln_delta, trend` | Scan comparison response |

---

## 87. `app/schemas/cicd.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `class ScanModeSchema(str, Enum)` | — | FULL, DIFF, FILE_ONLY |
| `class RepositoryConnectRequest(BaseModel)` | `repo_full_name, default_branch` | Connect repo request |
| `class ManualTriggerRequest(BaseModel)` | `scan_mode, branch, base_commit, head_commit` | Manual scan trigger request |
| `class GitHubWebhookHeaders(BaseModel)` | `event_type, delivery_id, signature` | Extracted webhook headers |
| `class WebhookRepository(BaseModel)` | `id, full_name, default_branch` | Minimal repo info from webhook |
| `class PushEventPayload(BaseModel)` | `ref, before, after, repository, ...` | GitHub push webhook payload |
| `class PullRequestEventPayload(BaseModel)` | `action, number, repository, pull_request, ...` | GitHub PR webhook payload |
| `..base_sha / head_sha / head_branch / pr_number` | — | Properties extracting PR details |
| `class RepositoryResponse(BaseModel)` | `id, full_name, github_repo_id, ...` | Repository response DTO |
| `class RepositoryDetailResponse(RepositoryResponse)` | `webhook_url, webhook_secret` | Extended response with secret |
| `class DeltaFinding(BaseModel)` | `file_name, type, severity, detection_id, status` | Single finding in delta report |
| `class DeltaSummary(BaseModel)` | `new_count, fixed_count, unchanged_count, ...` | Aggregate delta counts |
| `class DeltaReportResponse(BaseModel)` | `scan_id, new/fixed/unchanged findings, summary` | Full delta report response |
| `class BaselineResponse(BaseModel)` | `scan_id, commit_sha, finding_count, ...` | Baseline summary response |
| `class TimelineEntry(BaseModel)` | `scan_id, commit_sha, score, findings, ...` | Single timeline point |
| `class TimelineResponse(BaseModel)` | `repository, entries` | Vulnerability trend response |

---

## 88. `app/ai/router.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `classify_complexity(chunk) -> str` | `chunk` | Classify chunk as simple, medium, or complex |
| `route_chunk(chunk, depth) -> Optional[dict]` | `chunk, depth` | Route chunk to appropriate AI provider |
| `_try_provider(provider, prompt, name) -> Optional[dict]` | `provider, prompt, name` | Attempt provider, return None on failure |
| `analyze_chunks(chunks, depth) -> List[Dict]` | `chunks, depth` | Run AI analysis on all chunks |

---

## 89. `app/ai/confidence_engine.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `calculate_final_confidence(rule_confidence, ai_confidence, pattern_strength, has_rule_match, has_ai_match) -> float` | `...` | Combine rule + AI confidence into final score |
| `merge_rule_and_ai_findings(rule_findings, ai_findings) -> list` | `rule, ai` | Merge rule and AI findings, boost where both agree |
| `_types_match(type1, type2) -> bool` | `type1, type2` | Check if two vuln type names match |

---

## 90. `app/ai/normalizer.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `normalize_ai_response(response) -> Optional[Dict]` | `response` | Validate and normalize AI JSON response |
| `_sanitize_text(text) -> str` | `text` | Remove script injections and HTML from text |

---

## 91. `app/ai/prompt_templates.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `SYSTEM_PROMPT` | — | System prompt for AI security analysis |
| `build_analysis_prompt(chunk_content, file_name, language) -> str` | `content, file, lang` | Build standard analysis prompt |
| `build_deep_analysis_prompt(chunk_content, file_name, context) -> str` | `content, file, context` | Build deep analysis prompt |

---

## 92. `app/ai/providers/gemma.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `analyze(prompt) -> Optional[dict]` | `prompt` | Send analysis to Gemma via HuggingFace API |

---

## 93. `app/ai/providers/perplexity.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `analyze(prompt) -> Optional[dict]` | `prompt` | Send analysis to Perplexity sonar-pro API |

---

## 94. `app/ai/providers/phi3.py`
| Name | Parameters | Description |
|------|-----------|-------------|
| `analyze(prompt) -> Optional[dict]` | `prompt` | Send analysis to Phi-3 via HuggingFace API |

---

## 95. `app/ai/__init__.py`
**Empty file.**

---

## Summary Statistics

| Category | Files | Classes | Functions/Methods |
|----------|-------|---------|-------------------|
| API routes | 8 | 1 | ~45 |
| Auth | 4 (+1 empty) | 2 | ~20 |
| Middleware | 8 | 4 | ~25 |
| Models | 9 | 16 | — |
| Services | 19 | 8 | ~80 |
| Core | 4 | 3 | ~15 |
| DB | 4 | 3 | ~12 |
| Orchestration | 12 | 15 | ~70 |
| Scanner | 4 | 2 | ~20 |
| Queue | 5 | 5 | ~30 |
| Worker | 2 | 1 | ~10 |
| Schemas | 3 | 20+ | — |
| AI | 6 (+1 empty) | — | ~15 |
| **Total** | **95** | **~80** | **~340+** |
