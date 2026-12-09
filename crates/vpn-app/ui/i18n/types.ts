/**
 * A message that depends on a count: the form for each plural category of the language
 * (https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html).
 * English uses `one` and `other`; `ru` uses `one`, `few`, `many` and `other`.
 */
export interface Plural {
  zero?: string;
  one?: string;
  two?: string;
  few?: string;
  many?: string;
  other: string;
}

/** A translated text; `{name}` in it is replaced by the parameter `name`. */
export type Message = string | Plural;

/** The translations of one area: every key the English messages of that area have. */
export type Messages<T> = { readonly [K in keyof T]: Message };
