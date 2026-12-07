/**
 * "You changed this key; send people the new copy." An edit to your own key
 * (a subkey, its expiry) reaches nobody until its public key does, so the
 * key stays flagged until its public key is copied or downloaded, or the
 * reminder is dismissed.
 */

import { savePreference } from "~/hooks/usePreferences";
import { MAX_DISMISSED_OFFERS } from "~/lib/storage/preferences";
import { preferencesStore } from "~/lib/storage/preferences-store";

const same = (a: string, b: string) => a.toUpperCase() === b.toUpperCase();

export function hasUnsharedChanges(
  unshared: readonly string[],
  keyId: string,
): boolean {
  return unshared.some((id) => same(id, keyId));
}

export function markKeyChanged(keyId: string): void {
  const current = preferencesStore.get().unsharedKeyChanges;
  if (hasUnsharedChanges(current, keyId)) return;
  void savePreference({
    unsharedKeyChanges: [keyId, ...current].slice(0, MAX_DISMISSED_OFFERS),
  });
}

export function markKeyShared(keyId: string): void {
  const current = preferencesStore.get().unsharedKeyChanges;
  if (!hasUnsharedChanges(current, keyId)) return;
  void savePreference({
    unsharedKeyChanges: current.filter((id) => !same(id, keyId)),
  });
}
