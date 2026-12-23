export interface FilterExtension {
  readonly slug: string;
  readonly name: string;
  readonly vendor: string;
  readonly id: string;
  /** Files a web page can probe. Empty: can't be detected. */
  readonly resources: readonly string[];
  /** `false`: the probes couldn't be checked against the extension's package. */
  readonly verified: boolean;
}

export interface FilterSummary {
  totalScans: number;
  filteredUsers: number;
  unfilteredUsers: number;
  chromeOsUsers: number;
  catalogSize: number;
  items: (FilterExtension & { detectable: boolean; users: number; percent: number })[];
}

export const FILTER_EXTENSIONS: readonly FilterExtension[];
export function detectFilterExtensions(options?: { timeoutMs?: number; fetchImpl?: typeof fetch }): Promise<string[]>;
export function createFilterTracker(options?: { maxVisitors?: number }): {
  record(visitorKey: string | null, detected?: string[], info?: { chromeOs?: boolean }): boolean;
  summary(): FilterSummary;
  reset(): void;
};
