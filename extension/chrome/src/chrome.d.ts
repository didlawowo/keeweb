// Narrow declarations for only the Chrome APIs used by this extension.
interface BrowserTab {
  id?: number;
  url?: string;
  pendingUrl?: string;
  active?: boolean;
}
interface MessageSender {
  id?: string;
  url?: string;
  origin?: string;
  tab?: BrowserTab;
}
interface NativePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
}
interface InjectionResult<T> {
  documentId: string;
  frameId: number;
  result?: T;
}
declare const chrome: {
  runtime: {
    id: string;
    lastError?: { message?: string };
    getURL(path: string): string;
    connectNative(name: string): NativePort;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: { addListener(listener: (message: unknown, sender: MessageSender, reply: (response: unknown) => void) => boolean): void };
  };
  tabs: {
    query(query: { active: true; lastFocusedWindow: true }): Promise<BrowserTab[]>;
  };
  scripting: {
    executeScript<A extends unknown[], T>(injection: {
      target: { tabId: number; frameIds?: number[]; documentIds?: string[] };
      world: 'ISOLATED';
      func: (...args: A) => T;
      args: A;
    }): Promise<InjectionResult<T>[]>;
  };
};
