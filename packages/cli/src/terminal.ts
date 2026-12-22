/**
 * What this tool prints quotes the code it analysed and the files it was
 * given, and either may hold anything. Characters that a terminal acts on, or
 * that do not show, are written out as escapes before any text leaves the
 * tool: control characters, format characters such as the ones that turn the
 * direction of text, line and paragraph separators, characters that are
 * ignorable by default, and spaces other than the plain one.
 */
const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]|(?! )\p{Zs}/gu;

function escapeOf(character: string): string {
  return `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`;
}

/** One line of text for people, with every such character written as \u{...}. */
export function visibleLine(text: string): string {
  return text.replace(UNSEEN, escapeOf);
}

/** Text of several lines for people: the same, with line breaks and tabs left as they are. */
export function visible(text: string): string {
  return text.replace(UNSEEN, (character) =>
    character === "\n" || character === "\t" ? character : escapeOf(character),
  );
}

/**
 * JSON text with such characters written as JSON escapes. The data is the
 * same and only its spelling changes: JSON.stringify leaves DEL, the C1
 * controls and the format characters as they are, and a terminal acts on some
 * of them. The line breaks between the lines of the JSON text stay.
 */
export function plainJson(json: string): string {
  return json.replace(UNSEEN, (character) => {
    if (character === "\n") return character;
    let escaped = "";
    for (let index = 0; index < character.length; index++) {
      escaped += `\\u${character.charCodeAt(index).toString(16).padStart(4, "0")}`;
    }
    return escaped;
  });
}
