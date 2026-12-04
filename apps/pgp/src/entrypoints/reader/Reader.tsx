import { useCallback, useEffect, useRef, useState } from "react";
import { LockIcon } from "lucide-react";

import { SignerCard } from "~/components/workspace/SignerCard";
import {
  TranslateToggle,
  TranslationNote,
} from "~/components/workspace/TranslationPanel";
import { t } from "~/lib/i18n";
import {
  isReaderMessage,
  isReaderNonce,
  READER_PORT_PREFIX,
  type ReaderSigner,
  type ReaderTranslation,
} from "~/lib/reader-protocol";
import { forgetLastRegExpMatch } from "~/lib/utils/regexp-residue";

type View = "waiting" | "shown" | "locked" | "unavailable";

function closeSelf(): void {
  void chrome.tabs
    .getCurrent()
    .then((tab) => {
      if (tab?.id !== undefined) return chrome.tabs.remove(tab.id);
      window.close();
    })
    .catch(() => window.close());
}

/**
 * Reply's reader tab, driven entirely by the panel over a nonce-named port
 * (lib/reader-protocol). The text is written into the <pre> imperatively
 * and never enters React state or the element tree. A translation the
 * panel made comes along; the tab only switches between the two.
 */
export function Reader() {
  const [view, setView] = useState<View>("waiting");
  const [signer, setSigner] = useState<ReaderSigner | null>(null);
  const textRef = useRef<HTMLPreElement>(null);
  const originalRef = useRef("");
  const translationRef = useRef<ReaderTranslation | null>(null);
  // Display facts only; both texts stay in refs.
  const [translated, setTranslated] = useState<{
    from: string;
    to: string;
  } | null>(null);
  const [showingTranslation, setShowingTranslation] = useState(false);
  // The panel's choice at Reply, then the reader's own; kept across a lock.
  const chosenRef = useRef<boolean | null>(null);

  const paint = useCallback(() => {
    const show = chosenRef.current === true && translationRef.current !== null;
    setShowingTranslation(show);
    if (textRef.current) {
      textRef.current.textContent = show
        ? (translationRef.current?.text ?? "")
        : originalRef.current;
    }
  }, []);
  const toggle = () => {
    chosenRef.current = !showingTranslation;
    paint();
  };

  useEffect(() => {
    document.title = t("workspace_reader_title");
    const nonce = location.hash.slice(1);
    if (!isReaderNonce(nonce)) {
      setView("unavailable");
      return;
    }
    const clearText = () => {
      if (textRef.current) textRef.current.textContent = "";
      originalRef.current = "";
      translationRef.current = null;
      setTranslated(null);
      forgetLastRegExpMatch();
    };
    const port = chrome.runtime.connect({ name: READER_PORT_PREFIX + nonce });
    const noAnswer = setTimeout(() => setView("unavailable"), 3_000);

    // Only after an answer does a disconnect mean "the panel closed".
    let answered = false;
    port.onMessage.addListener((msg: unknown) => {
      if (!isReaderMessage(msg)) return;
      answered = true;
      clearTimeout(noAnswer);
      if (msg.type === "locked") {
        clearText();
        // The signer is contact data, which the lock protects too.
        setSigner(null);
        setView("locked");
        return;
      }
      const tr = msg.translation;
      originalRef.current = msg.text;
      translationRef.current = tr ?? null;
      setTranslated(tr ? { from: tr.from, to: tr.to } : null);
      chosenRef.current ??= tr?.showing ?? false;
      paint();
      setSigner(msg.signer);
      setView("shown");
    });
    port.onDisconnect.addListener(() => {
      clearTimeout(noAnswer);
      clearText();
      setSigner(null);
      if (answered) closeSelf();
      else setView("unavailable");
    });
    return () => {
      clearTimeout(noAnswer);
      port.disconnect();
    };
  }, [paint]);

  const shown = view === "shown";
  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col px-6 py-8">
      {shown && signer && (
        <div className="mb-3">
          {/* The panel's own card: same verdict in both places. */}
          <SignerCard state={signer} />
        </div>
      )}
      {/* Always mounted so the text has a node; hidden when empty. The
          toggle floats in the box's corner, as in the panel's result. */}
      <div className={`relative ${shown ? "" : "hidden"}`}>
        <pre
          id="message"
          ref={textRef}
          tabIndex={0}
          className={`bg-card rounded-xl p-4 font-mono text-xs break-all whitespace-pre-wrap focus:outline-none ${
            translated ? "pb-12" : ""
          }`}
        />
        {translated && (
          <div className="pointer-events-none absolute inset-x-2 bottom-2 flex items-center justify-end gap-2">
            <TranslationNote
              status={{ kind: "done", from: translated.from }}
              showing={showingTranslation}
            />
            {/* The panel's own toggle; the tab never translates. */}
            <TranslateToggle
              status={{ kind: "done", from: translated.from }}
              showing={showingTranslation}
              hasTranslation
              onTranslate={toggle}
              onToggle={toggle}
              targetLanguage={translated.to}
            />
          </div>
        )}
      </div>
      {(view === "locked" || view === "unavailable") && (
        <div className="flex flex-1 flex-col items-center justify-center gap-4 text-center">
          <div className="bg-card text-muted-foreground flex size-[72px] items-center justify-center rounded-[18px]">
            <LockIcon className="size-7" aria-hidden="true" />
          </div>
          <p className="text-muted-foreground text-sm">
            {view === "locked"
              ? t("workspace_reader_locked")
              : t("workspace_reader_unavailable")}
          </p>
        </div>
      )}
    </main>
  );
}
