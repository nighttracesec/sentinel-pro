declare module 'web-tree-sitter' {
  export interface Point {
    row: number;
    column: number;
  }

  export class Node {
    type: string;
    text: string;
    children: Node[];
    startIndex: number;
    endIndex: number;
    startPosition: Point;
    endPosition: Point;
  }

  export class Language {
    static load(path: string): Promise<Language>;
  }

  export class Parser {
    static init(): Promise<void>;
    setLanguage(language: Language): void;
    parse(source: string): { rootNode: Node };
  }
}
