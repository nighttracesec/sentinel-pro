/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
declare module 'js-yaml' {
  export function load(str: string): any;
  export function dump(obj: any, opts?: any): string;
}
