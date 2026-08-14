/// <reference types="node" />

export interface SecretOptions {
  encoding?: BufferEncoding;
  ttl?: number;
  maxAge?: number;
  wipeOnRead?: boolean;
}

export class Secret {
  readonly length: number;
  readonly entropy: number;
  readonly createdAt: number;
  readonly wiped: boolean;
  constructor(value: string | Buffer, options?: SecretOptions);
  read(): string;
  toString(): string;
  expired(): boolean;
  wipe(): void;
  destroy(): void;
  redact(): string;
}

export interface MonitorOptions {
  interval?: number;
  maxAge?: number;
  minLength?: number;
  entropyThreshold?: number;
  scanHeap?: boolean;
  heapScanInterval?: number;
}

export class Monitor {
  interval: number;
  maxAge: number;
  minLength: number;
  entropyThreshold: number;
  scanHeap: boolean;
  heapScanInterval: number;
  constructor(options?: MonitorOptions);
  on(event: 'alert' | 'warn' | 'start' | 'stop', fn: (...args: any[]) => void): this;
  observe(secret: Secret): void;
  release(secret: Secret): void;
  start(options?: MonitorOptions): this;
  stop(): this;
  scanHeap(): void;
}

export interface Strobe {
  (value: string | Buffer, options?: SecretOptions): Secret;
  Secret: typeof Secret;
  Monitor: typeof Monitor;
  createSecret: (value: string | Buffer, options?: SecretOptions) => Secret;
  monitor: Monitor;
  start(options?: MonitorOptions): Monitor;
  stop(): Monitor;
}

declare const strobe: Strobe;
export default strobe;