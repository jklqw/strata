import test from "node:test";
import assert from "node:assert/strict";
import { StrataClient, StrataError, OPENAPI_VERSION, API_PATHS } from "../dist/index.js";

test("generated OpenAPI metadata is v1.0.0 with core paths", () => {
  assert.equal(OPENAPI_VERSION, "1.0.0");
  assert.ok("/v1/sandboxes" in API_PATHS);
  assert.ok("/v1/sandboxes/{id}/oom" in API_PATHS);
  assert.ok("/v1/owners/{owner}/usage" in API_PATHS);
});

test("StrataClient sends Idempotency-Key and decodes StrataError", async () => {
  let seenIdem = "";
  const mockFetch = async (url, init) => {
    const headers = init?.headers ?? {};
    if (String(url).endsWith("/checkpoints")) {
      seenIdem = headers["Idempotency-Key"] ?? "";
      return new Response(JSON.stringify({ job_id: "job_42" }), {
        status: 202,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(
      JSON.stringify({
        code: "capacity_exceeded",
        message: "no memory",
        request_id: "req_ts_1",
        details: { resource: "memory_mb" },
      }),
      { status: 409, headers: { "Content-Type": "application/json" } },
    );
  };

  const client = new StrataClient({ baseUrl: "http://127.0.0.1:8080", fetch: mockFetch });
  const job = await client.createCheckpoint("sbx_1", { scope: "both" }, { idempotencyKey: "k-1" });
  assert.equal(job.job_id, "job_42");
  assert.equal(seenIdem, "k-1");

  await assert.rejects(
    () => client.startSandbox("sbx_1"),
    (err) =>
      err instanceof StrataError &&
      err.status === 409 &&
      err.code === "capacity_exceeded" &&
      err.requestId === "req_ts_1",
  );

  assert.equal(client.terminalURL("sbx_1"), "ws://127.0.0.1:8080/v1/sandboxes/sbx_1/terminal");
  assert.equal(client.portTunnelURL("sbx_1", 3000), "ws://127.0.0.1:8080/v1/sandboxes/sbx_1/ports/3000/tunnel");
});
