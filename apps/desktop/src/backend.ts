import { startServer, type RunningServer } from '@cyberforge/server';

export interface BackendStartOptions {
  dbPath: string;
  staticDir: string;
}

export class DesktopBackend {
  private running: RunningServer | null = null;

  public get port(): number | null {
    return this.running?.port ?? null;
  }

  public get url(): string | null {
    return this.running?.url ?? null;
  }

  public async start(options: BackendStartOptions): Promise<{ port: number; url: string }> {
    if (this.running) {
      return { port: this.running.port, url: this.running.url };
    }

    const started = await startServer({
      host: '127.0.0.1',
      port: 0,
      dbPath: options.dbPath,
      staticDir: options.staticDir,
      desktopMode: true,
    });

    this.running = started;
    try {
      await this.waitForHealth(15000);
    } catch (err) {
      await this.stop();
      throw err;
    }

    return { port: started.port, url: started.url };
  }

  public async waitForHealth(timeoutMs = 15000): Promise<void> {
    if (!this.running) {
      throw new Error('Backend server is not started.');
    }
    const endpoint = `${this.running.url}/api/health`;
    const deadline = Date.now() + timeoutMs;
    let lastError: unknown = null;

    while (Date.now() < deadline) {
      try {
        const res = await fetch(endpoint, { signal: AbortSignal.timeout(2000) });
        if (res.ok) {
          const payload = (await res.json()) as { status?: string; isolation?: string };
          if (payload.status === 'ok' && payload.isolation === 'strict-offline-sandbox') {
            return;
          }
          lastError = new Error(`Unexpected health payload: ${JSON.stringify(payload)}`);
        } else {
          lastError = new Error(`Health endpoint returned HTTP ${res.status}`);
        }
      } catch (err) {
        lastError = err;
      }
      await new Promise((resolve) => setTimeout(resolve, 120));
    }

    throw new Error(
      `CyberForge backend failed health check within ${timeoutMs}ms: ${
        lastError instanceof Error ? lastError.message : String(lastError)
      }`
    );
  }

  public async stop(): Promise<void> {
    const current = this.running;
    this.running = null;
    if (!current) return;
    await current.close();
  }
}
