import type {
  Checkpoint,
  CreateCheckpointRequest,
  CreateSandboxRequest,
  ErrorEnvelope,
  HealthResponse,
  HostInfo,
  Job,
  JobResponse,
  OOMHistoryResponse,
  OwnerStatsResponse,
  OwnerUsage,
  Sandbox,
  SandboxStatsResponse,
  SandboxUsage,
  StrataClientOptions,
  StrataEvent,
  UpdateSandboxRequest,
} from "./types.js";

export class StrataError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: unknown;
  public readonly requestId?: string;

  constructor(status: number, body: ErrorEnvelope) {
    super(
      body.request_id
        ? `strata api ${status} (${body.code}): ${body.message} [request_id=${body.request_id}]`
        : `strata api ${status} (${body.code}): ${body.message}`,
    );
    this.name = "StrataError";
    this.status = status;
    this.code = body.code;
    this.details = body.details;
    this.requestId = body.request_id;
  }
}

export interface RequestOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export class StrataClient {
  private readonly baseUrl: string;
  private readonly token?: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly defaultHeaders: Record<string, string>;

  constructor(opts: StrataClientOptions) {
    if (!opts.baseUrl) {
      throw new Error("StrataClient requires baseUrl");
    }
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.token = opts.token;
    this.fetchImpl = opts.fetch ?? globalThis.fetch;
    this.defaultHeaders = { ...(opts.headers ?? {}) };
  }

  private buildHeaders(extra?: RequestOptions): Record<string, string> {
    const h: Record<string, string> = {
      Accept: "application/json",
      ...this.defaultHeaders,
      ...(extra?.headers ?? {}),
    };
    if (this.token) {
      h.Authorization = `Bearer ${this.token}`;
    }
    if (extra?.idempotencyKey) {
      h["Idempotency-Key"] = extra.idempotencyKey;
    }
    return h;
  }

  async requestJSON<T>(
    method: string,
    path: string,
    body?: unknown,
    opts?: RequestOptions,
  ): Promise<T> {
    const headers = this.buildHeaders(opts);
    let payload: string | undefined;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: payload,
      signal: opts?.signal,
    });
    if (!res.ok) {
      let errBody: ErrorEnvelope = {
        code: "http_error",
        message: res.statusText || `HTTP ${res.status}`,
      };
      try {
        const parsed = (await res.json()) as Partial<ErrorEnvelope>;
        if (parsed && typeof parsed.code === "string") {
          errBody = {
            code: parsed.code,
            message: parsed.message ?? errBody.message,
            details: parsed.details,
            request_id: parsed.request_id,
          };
        }
      } catch {
        // Keep fallback envelope when response body is not JSON.
      }
      throw new StrataError(res.status, errBody);
    }
    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  }

  healthz(opts?: RequestOptions): Promise<HealthResponse> {
    return this.requestJSON("GET", "/healthz", undefined, opts);
  }

  readyz(opts?: RequestOptions): Promise<HealthResponse> {
    return this.requestJSON("GET", "/readyz", undefined, opts);
  }

  host(opts?: RequestOptions): Promise<HostInfo> {
    return this.requestJSON("GET", "/v1/host", undefined, opts);
  }

  listSandboxes(owner?: string, opts?: RequestOptions): Promise<Sandbox[]> {
    const qs = owner ? `?owner=${encodeURIComponent(owner)}` : "";
    return this.requestJSON("GET", `/v1/sandboxes${qs}`, undefined, opts);
  }

  getSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("GET", `/v1/sandboxes/${encodeURIComponent(id)}`, undefined, opts);
  }

  createSandbox(req: CreateSandboxRequest, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", "/v1/sandboxes", req, opts);
  }

  updateSandbox(id: string, req: UpdateSandboxRequest, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("PATCH", `/v1/sandboxes/${encodeURIComponent(id)}`, req, opts);
  }

  deleteSandbox(id: string, purge = false, opts?: RequestOptions): Promise<Sandbox> {
    const qs = purge ? "?purge=true" : "";
    return this.requestJSON("DELETE", `/v1/sandboxes/${encodeURIComponent(id)}${qs}`, undefined, opts);
  }

  startSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:start`, undefined, opts);
  }

  stopSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:stop`, undefined, opts);
  }

  pauseSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:pause`, undefined, opts);
  }

  resumeSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:resume`, undefined, opts);
  }

  evictSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:evict`, undefined, opts);
  }

  hydrateSandbox(id: string, opts?: RequestOptions): Promise<Sandbox> {
    return this.requestJSON("POST", `/v1/sandboxes/${encodeURIComponent(id)}:hydrate`, undefined, opts);
  }

  getSandboxStats(id: string, history = false, opts?: RequestOptions): Promise<SandboxStatsResponse> {
    const qs = history ? "?history=true" : "";
    return this.requestJSON("GET", `/v1/sandboxes/${encodeURIComponent(id)}/stats${qs}`, undefined, opts);
  }

  listStats(owner?: string, opts?: RequestOptions): Promise<OwnerStatsResponse> {
    const qs = owner ? `?owner=${encodeURIComponent(owner)}` : "";
    return this.requestJSON("GET", `/v1/stats${qs}`, undefined, opts);
  }

  getSandboxUsage(id: string, opts?: RequestOptions): Promise<SandboxUsage> {
    return this.requestJSON("GET", `/v1/sandboxes/${encodeURIComponent(id)}/usage`, undefined, opts);
  }

  getOwnerUsage(owner: string, opts?: RequestOptions): Promise<OwnerUsage> {
    return this.requestJSON("GET", `/v1/owners/${encodeURIComponent(owner)}/usage`, undefined, opts);
  }

  listOOMEvents(id: string, opts?: RequestOptions): Promise<OOMHistoryResponse> {
    return this.requestJSON("GET", `/v1/sandboxes/${encodeURIComponent(id)}/oom`, undefined, opts);
  }

  listCheckpoints(sandboxId: string, opts?: RequestOptions): Promise<Checkpoint[]> {
    return this.requestJSON(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints`,
      undefined,
      opts,
    );
  }

  createCheckpoint(
    sandboxId: string,
    req: CreateCheckpointRequest,
    opts?: RequestOptions,
  ): Promise<JobResponse> {
    return this.requestJSON(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints`,
      req,
      opts,
    );
  }

  getJob(jobId: string, opts?: RequestOptions): Promise<Job> {
    return this.requestJSON("GET", `/v1/jobs/${encodeURIComponent(jobId)}`, undefined, opts);
  }

  cancelJob(jobId: string, opts?: RequestOptions): Promise<Job> {
    return this.requestJSON("POST", `/v1/jobs/${encodeURIComponent(jobId)}:cancel`, undefined, opts);
  }

  terminalURL(sandboxId: string): string {
    const wsBase = this.baseUrl.replace(/^http/, "ws");
    return `${wsBase}/v1/sandboxes/${encodeURIComponent(sandboxId)}/terminal`;
  }

  portTunnelURL(sandboxId: string, port: number): string {
    const wsBase = this.baseUrl.replace(/^http/, "ws");
    return `${wsBase}/v1/sandboxes/${encodeURIComponent(sandboxId)}/ports/${port}/tunnel`;
  }

  async *streamEvents(
    params?: { owner?: string; sandboxId?: string; signal?: AbortSignal },
  ): AsyncGenerator<StrataEvent> {
    const q = new URLSearchParams();
    if (params?.owner) q.set("owner", params.owner);
    if (params?.sandboxId) q.set("sandbox_id", params.sandboxId);
    const qs = q.toString() ? `?${q.toString()}` : "";
    const res = await this.fetchImpl(`${this.baseUrl}/v1/events${qs}`, {
      method: "GET",
      headers: this.buildHeaders({ headers: { Accept: "text/event-stream" } }),
      signal: params?.signal,
    });
    if (!res.ok || !res.body) {
      throw new StrataError(res.status, {
        code: "stream_error",
        message: `SSE failed: ${res.status}`,
      });
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx = buffer.indexOf("\n\n");
        while (idx !== -1) {
          const chunk = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          idx = buffer.indexOf("\n\n");
          const dataLines = chunk
            .split("\n")
            .filter((l) => l.startsWith("data:"))
            .map((l) => l.slice(5).trim());
          if (dataLines.length === 0) continue;
          const raw = dataLines.join("\n");
          try {
            yield JSON.parse(raw) as StrataEvent;
          } catch {
            // Skip non-JSON heartbeat/comment frames.
          }
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}
