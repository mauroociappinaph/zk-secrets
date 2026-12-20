/** The part of madge's API the cycles test uses (madge ships no types; avoids another dependency). */
declare module "madge" {
  interface MadgeResult {
    circular(): string[][];
    warnings(): { skipped: string[] };
  }
  export default function madge(path: string, config?: { fileExtensions?: string[] }): Promise<MadgeResult>;
}
