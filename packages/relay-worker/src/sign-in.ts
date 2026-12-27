/// The code a person compares when a device answers a chat app's sign-in, made from the sign-in itself. The device adds
/// a fresh nonce after it has the details, so nobody can search for details that give a chosen code. The page and the
/// device each work the code out; neither shows one the other sent. It guards against mix-ups and swapped links, not
/// against a dishonest relay, which draws the page.

export interface SignIn {
  name: string; client: string; redirect: string; challenge: string; scopes: string[]; ends: string | null; nonce: string;
}

const utf8 = (text: string) => new TextEncoder().encode(text);
const SIGN_IN_DOMAIN = 'colophon/chat-sign-in/1\n';
/// The version in the line above, told to devices so they can tell an older relay, which says nothing.
export const SIGN_IN_VERSION = 1;

/// Characters that show nothing (U+2800 is the empty Braille pattern), and every kind of space.
const UNSEEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Default_Ignorable_Code_Point}\u2800]/gu;
const SPACES = /[\s\p{Z}]+/gu;

/// A chat app's name as the device takes it, which refuses others and hashes it as sent: no control characters or ones
/// that show nothing, no space around it, whole characters, and at most 60 characters and 120 bytes.
export function chatName(value: unknown): string {
  let name = '';
  let length = 0;
  for (const character of String(value ?? '').replace(SPACES, ' ').replace(UNSEEN, '').trim()) {
    if (++length > 60 || utf8(name + character).byteLength > 120) break;
    name += character;
  }
  return name.trim() || 'Chat app';
}

/// Whether a device takes this return address, and every URL parser reads the same host in it: https, or http on this
/// computer, with a lower-case scheme and no user part, fragment or odd port. A browser reads `https://a.example\@b.example/` as a.example and other
/// parsers as b.example, so a device could show a different host from the one returned to.
export function plainAddress(address: string): boolean {
  if (!/^https?:\/\/[\x21-\x7e]+$/.test(address) || /[\\#]/.test(address) || address.length > 2048) return false;
  try {
    const url = new URL(address);
    const authority = returnsTo(address).toLowerCase();
    if (url.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(url.hostname)) return false;
    return url.port !== '0' && (authority === url.host || authority === `${url.host}:${url.protocol === 'https:' ? 443 : 80}`);
  } catch { return false; }
}

/// Where the sign-in returns to, in the words the device shows: the site and any port, exactly as in the address.
export const returnsTo = (address: string): string => address.replace(/^https?:\/\//, '').split(/[/?]/, 1)[0];

/// SHA-256, in hex, of the sign-in as canonical JSON (RFC 8785): keys in order, and strings as JSON.stringify writes
/// them. `chatName` leaves no lone surrogates, and everything else is plain ASCII.
export async function signInDigest(signIn: SignIn): Promise<string> {
  const text = JSON.stringify({
    challenge: signIn.challenge, client: signIn.client, ends: signIn.ends, name: signIn.name, nonce: signIn.nonce,
    redirect: signIn.redirect, scopes: [...new Set(signIn.scopes)].sort(),
  });
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(SIGN_IN_DOMAIN + text)));
  return [...digest].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

/// The six digits both sides show, from the first 48 bits of the digest.
export function codeOf(digest: string): string {
  const digits = String(Number.parseInt(digest.slice(0, 12), 16) % 1_000_000).padStart(6, '0');
  return `${digits.slice(0, 3)}-${digits.slice(3)}`;
}

/// 256 bits, as lower-case hex.
export const isNonce = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
