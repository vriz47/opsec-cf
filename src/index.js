import { DurableObject } from "cloudflare:workers";

const IMAGE = "docker.io/library/python:3.12-slim";
const CMD = [
  "bash", "-lc",
  "apt-get update && apt-get install -y --no-install-recommends tor curl ca-certificates procps iproute2 util-linux dnsutils git bash && " +
  "rm -rf /var/lib/apt/lists/* && " +
  "git clone --depth 1 https://github.com/vriz47/opsec-cf /opt/opsec-cf && " +
  "chmod +x /opt/opsec-cf/opsec /opt/opsec-cf/cf-entrypoint.sh && " +
  "exec /opt/opsec-cf/cf-entrypoint.sh"
];

export class OpsecContainer extends DurableObject {
  async fetch(request) {
    await this.ready();
    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    const fwd = new Request(url, request);
    fwd.headers.delete("host");
    return this.ctx.container.getTcpPort(8080).fetch(fwd);
  }

  async ready() {
    if (!this.ctx.container.running) {
      this.ctx.container.start({
        image: IMAGE,
        enableInternet: true,
        command: CMD,
        env: { BRIDGE_KEY: this.env.BRIDGE_KEY || "" },
      });
    }
    for (let i = 0; i < 180; i++) {
      try {
        const r = await this.ctx.container.getTcpPort(8080).fetch("http://container/health", { signal: AbortSignal.timeout(2000) });
        if (r.ok) return;
      } catch {}
      await new Promise(r => setTimeout(r, 1000));
    }
    throw new Error("opsec container not ready");
  }
}

export default {
  async fetch(request, env) {
    const id = request.headers.get("x-opsec-id") || "main";
    return env.OPSEC.getByName(id).fetch(request);
  },
};
