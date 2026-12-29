import type { Response } from 'express';
import {
  CyberForgeEngine,
  buildSkillTree,
  COMMAND_CATALOG,
  CURRICULUM_LEVELS,
  KALI_TOOL_DOCS,
  MISSION_CATALOG,
  type SimulationState,
} from '@cyberforge/sim-core';
import { CyberForgeDatabase } from './db.js';

export class StateManager {
  public readonly engine: CyberForgeEngine;
  public readonly db: CyberForgeDatabase;
  private sseClients = new Set<Response>();

  constructor(dbPath?: string) {
    this.db = new CyberForgeDatabase(dbPath);
    const hydrated = this.db.loadState();
    this.engine = new CyberForgeEngine(hydrated ?? undefined);
    if (!hydrated) {
      this.persist();
    }
  }

  public registerSse(res: Response): void {
    this.sseClients.add(res);
    res.on('close', () => {
      this.sseClients.delete(res);
    });
  }

  public persist(eventType = 'state_update', payload?: unknown): void {
    this.db.saveState(this.engine.getState());
    this.broadcast(eventType, payload ?? { updatedAt: new Date().toISOString() });
  }

  public broadcast(eventType: string, payload: unknown): void {
    const chunk = `event: ${eventType}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(chunk);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  public getMutationPayload(): {
    state: SimulationState;
    skillTree: ReturnType<typeof buildSkillTree>;
  } {
    const state = this.engine.getState();
    return {
      state,
      skillTree: buildSkillTree(state),
    };
  }

  public getFullClientPayload(): {
    state: SimulationState;
    skillTree: ReturnType<typeof buildSkillTree>;
    catalogs: {
      commandsCount: number;
      missions: typeof MISSION_CATALOG;
      curriculum: typeof CURRICULUM_LEVELS;
      tools: typeof KALI_TOOL_DOCS;
    };
  } {
    const state = this.engine.getState();
    return {
      state,
      skillTree: buildSkillTree(state),
      catalogs: {
        commandsCount: COMMAND_CATALOG.length,
        missions: MISSION_CATALOG,
        curriculum: CURRICULUM_LEVELS,
        tools: KALI_TOOL_DOCS,
      },
    };
  }

  public close(): void {
    for (const c of this.sseClients) {
      try {
        c.end();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
    this.db.close();
  }
}
