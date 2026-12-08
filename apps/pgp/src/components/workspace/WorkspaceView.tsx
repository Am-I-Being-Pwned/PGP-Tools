import { use, useCallback, useEffect, useRef } from "react";
import { ArrowLeftIcon, ReplyIcon } from "lucide-react";

import {
  ariaKeyShortcuts,
  Block,
  Button,
  cn,
  isMacPlatform,
  Switch,
} from "@amibeingpwned/ui";

import { HoverHint } from "~/components/shared/HoverHint";
import { KeyAvatar } from "~/components/shared/KeyAvatar";
import {
  useDelayedFlag,
  useNav,
  usePreferences,
  WorkspaceBridgeContext,
  type WorkspaceCommands,
  type WorkspaceSnapshot,
} from "~/hooks";
import { REPLY_SHORTCUT } from "~/lib/actions/definitions";
import {
  buildEncryptRecipients,
  resolveSelectedRecipients,
  toSelectedRecipient,
} from "~/lib/encrypt-recipients";
import type { RemedyAction } from "~/lib/errors/present";
import { t } from "~/lib/i18n";
import type { WorkspaceAction } from "~/lib/messages";
import type { ReaderSigner, ReaderTranslation } from "~/lib/reader-protocol";
import { isPgpRecord, isSshRecord } from "~/lib/storage/key-kind";
import { displayUserId, formatKeyDisplayName } from "~/lib/utils/key-naming";
import type { WorkspaceDraftSource } from "~/lib/workspace-draft";
import { KeySelector } from "./KeySelector";
import { MessagePasswordPage } from "./MessagePasswordPage";
import { selectionEngine } from "./recipient-engine";
import { RecipientPicker } from "./RecipientPicker";
import { ResultActions } from "./ResultActions";
import { TranslateToggle, TranslationNote } from "./TranslationPanel";
import { useAutoRun } from "./useAutoRun";
import { useClearWithUndo } from "./useClearWithUndo";
import { useResultActions } from "./useResultActions";
import { useSignerRecheck } from "./useSignerRecheck";
import { useVerifyPair } from "./useVerifyPair";
import { useWorkspace, type WorkspaceIntake } from "./useWorkspace";
import { useWorkspaceKeyboard } from "./useWorkspaceKeyboard";
import { useWorkspaceTranslation } from "./useWorkspaceTranslation";
import type { Mode } from "./workspace-state";
import { deriveWorkspaceView } from "./workspace-view";
import { WorkspaceInput } from "./WorkspaceInput";
import { WorkspaceResults } from "./WorkspaceResults";
import {
  EncryptOptions,
  MainActions,
  PasswordPrompt,
  ResetButton,
  RunNotices,
  SignKeyPickers,
  useEncryptToggles,
} from "./WorkspaceSections";

interface WorkspaceViewProps {
  pendingAction?: { action: WorkspaceAction; text: string } | null;
  onClearPending?: () => void;
  /** Stores still loading or keys still opening: an auto-run waits. */
  vaultSettling?: boolean;
  /** The first look for a context-menu op hasn't answered yet. */
  awaitingPendingOp?: boolean;
  onOpenReply?: (
    text: string,
    signer: ReaderSigner,
    translation?: ReaderTranslation,
    translateTo?: string,
  ) => Promise<void>;
  restoreDraft?: Uint8Array | null;
  onDraftRestored?: () => void;
  onRegisterDraftSource?: (src: WorkspaceDraftSource | null) => void;
  intake?: WorkspaceIntake | null;
  onIntakeConsumed?: () => void;
}

export function WorkspaceView({
  pendingAction,
  onClearPending,
  vaultSettling = false,
  awaitingPendingOp = false,
  onOpenReply,
  restoreDraft,
  onDraftRestored,
  onRegisterDraftSource,
  intake,
  onIntakeConsumed,
}: WorkspaceViewProps) {
  const ws = useWorkspace({
    pendingAction,
    onClearPending,
    restoreDraft,
    onDraftRestored,
    onRegisterDraftSource,
    intake,
    onIntakeConsumed,
  });
  const { state: s, dispatch, myKeys, contacts } = ws;
  const { openImport, showTab } = useNav();
  const {
    crxSigningEnabled,
    defaultKeyId,
    aiTranslateEnabled,
    translationTargetLanguage,
    signWhenEncrypting: alsoSign,
    encryptToSelf,
    historyEnabled: saveToHistory,
    recentRecipients,
  } = usePreferences();

  const onNavigateToKeys = useCallback(
    (prefill?: string) => (prefill ? openImport({ prefill }) : showTab("keys")),
    [openImport, showTab],
  );
  const v = deriveWorkspaceView(s, {
    canCrxSign: ws.canCrxSign,
    passwordReady: ws.passwordReady,
    crxSigningEnabled,
  });
  const { prompt } = s;
  const resetResults = () => dispatch({ type: "reset-results" });
  const resetAll = () => dispatch({ type: "reset-all" });
  const setMode = (mode: Mode) => dispatch({ type: "mode-picked", mode });

  const {
    translation,
    composeTranslation,
    setComposedText,
    composeToolsRef,
    onToolsReady,
    composeCanEdit,
    translateEnabled,
    resultCanTranslate,
  } = useWorkspaceTranslation(ws, {
    targetLanguage: translationTargetLanguage,
    aiTranslateEnabled,
    done: v.done,
    hasOutputText: v.hasOutputText,
  });
  const { inputElRef } = ws;

  const showLoadingLabel = useDelayedFlag(v.loading);

  const selectedRecipientKeys = resolveSelectedRecipients(
    s.recipientIds,
    contacts,
    myKeys,
  );
  const encryptEngine = selectionEngine(selectedRecipientKeys);
  const signKeyChoices = myKeys.filter((k) => isPgpRecord(k) && !k.revoked);
  const signerInHeader =
    s.mode === "sign" && !v.showCrxSign && signKeyChoices.length > 0;
  const signBlockedReason =
    encryptEngine === "ssh"
      ? t("workspace_sign_blocked_age")
      : signKeyChoices.length === 0
        ? myKeys.some((k) => isPgpRecord(k) && k.revoked)
          ? t("workspace_sign_blocked_revoked")
          : t("workspace_sign_blocked_no_pgp_key")
        : undefined;
  const signer =
    signKeyChoices.find((k) => k.keyId === ws.selectedKeyId) ??
    signKeyChoices.at(0);
  const signerName = signer
    ? formatKeyDisplayName(displayUserId(signer))
    : { name: "", detail: "" };
  // Asked of the encrypt's own function so the preview can't disagree.
  const selfExcluded =
    s.mode === "encrypt" && s.recipientIds.length > 0
      ? buildEncryptRecipients({
          recipients: selectedRecipientKeys.map(toSelectedRecipient),
          encryptToSelf,
          ownKeys: myKeys,
          // The operation's own signer (`pgpSignerId`), never a revoked key.
          signingKeyId:
            alsoSign && !signBlockedReason ? (signer?.keyId ?? null) : null,
          defaultKeyId,
        }).selfExcluded
      : false;

  const hasStaged =
    s.input.len > 0 || s.files.length > 0 || s.recipientIds.length > 0;
  const { focusMessageBox, clear, clearText, resetAndRefocus } =
    useClearWithUndo(ws, v);
  const { copied, handleCopy, saveCrx, openReply } = useResultActions(
    ws,
    v,
    onOpenReply,
    () =>
      ws.hasTranslation && translation.status.kind === "done"
        ? {
            translation: {
              text: ws.getTranslation(),
              from: translation.status.from,
              to: translationTargetLanguage,
              showing: translation.showing,
            },
          }
        : aiTranslateEnabled
          ? { translateTo: translationTargetLanguage }
          : {},
  );
  const lookupSigner = useSignerRecheck(ws, v);

  useWorkspaceKeyboard({
    mode: s.mode,
    showFullOutput: v.showFullOutput,
    hasStaged,
    promptOpen: prompt !== null,
    onBack: resetResults,
    onClear: () => clear(t("workspace_cleared_toast")),
    onResetMode: () => dispatch({ type: "mode-reset" }),
    focusMessageBox,
    inputElRef,
  });

  const { setEncryptToSelf, setAlsoSign, setSaveToHistory } =
    useEncryptToggles(ws);

  const runMain = () => {
    if (v.done && s.mode === "verify") resetAll();
    else void ws.execute();
  };

  const hideForAutoRun = useAutoRun(ws, {
    vaultSettling,
    arriving:
      awaitingPendingOp ||
      (!!pendingAction?.text &&
        (pendingAction.action === "decrypt" ||
          pendingAction.action === "verify")),
    canRun: v.canRun,
  });

  const verifyPair = useVerifyPair(ws, { vaultSettling });

  const bridge = use(WorkspaceBridgeContext);
  const commands: WorkspaceCommands = {
    setMode,
    execute: () => {
      if (v.canRun) runMain();
    },
    clearInput: resetAll,
    copyOutput: () => {
      if (v.resultHasOutput) void handleCopy();
    },
    downloadOutput: () => {
      if (v.hasDownload) ws.triggerDownload();
    },
    reply: openReply,
    translateOutput: () => {
      if (ws.hasTranslation) {
        if (!translation.showing) translation.toggle();
      } else {
        void translation.translate();
      }
    },
    applyStyle: (style) => composeToolsRef.current?.applyStyle(style),
    openFind: () => composeToolsRef.current?.openFind(),
    translateTo: (language) => void composeTranslation.translate(language),
    toggleEncryptToSelf: () => setEncryptToSelf(!encryptToSelf),
    toggleAlsoSign: () => setAlsoSign(!alsoSign),
    toggleSaveToHistory: () => setSaveToHistory(!saveToHistory),
  };
  const snapshot: WorkspaceSnapshot = {
    mode: s.mode,
    hasInput: v.hasInput,
    canEncrypt: v.canEncrypt,
    encryptEngine,
    hasOutput: v.resultHasOutput,
    hasDownload: v.hasDownload,
    resultCanTranslate,
    resultCanReply: v.canReply,
    composeCanEdit,
    translateEnabled,
    translateTarget: composeTranslation.targetLanguage,
  };
  useEffect(() => bridge?.publish(snapshot, commands));
  useEffect(() => () => bridge?.publish(null, null), [bridge]);

  const passwordInputRef = useRef<HTMLInputElement>(null);
  const remedyAction = v.error?.remedy?.action;
  const handleRemedy =
    remedyAction === "retry" ||
    remedyAction === "import-key" ||
    (remedyAction === "unlock" && prompt !== null)
      ? (action: RemedyAction) => {
          if (action === "import-key") onNavigateToKeys();
          else if (action === "retry") void ws.execute();
          else if (action === "unlock") passwordInputRef.current?.focus();
        }
      : undefined;

  const decryptKeyChoices =
    s.mode === "decrypt" && ws.isAge ? myKeys.filter(isSshRecord) : myKeys;

  const resultProps = { ws, v, onLookupSigner: lookupSigner };

  if (v.showFullOutput) {
    return (
      <div className="flex h-full flex-col gap-3">
        <div className="flex items-center">
          <Button
            variant="ghost"
            size="sm"
            className="text-muted-foreground hover:text-foreground -ml-2 h-8 gap-1 px-2"
            onClick={resetResults}
          >
            <ArrowLeftIcon className="h-4 w-4" />
            {t("common_back")}
          </Button>
        </div>
        <WorkspaceResults
          {...resultProps}
          fullHeight
          // Built here so the translation refs stay owned by the wiping workspace.
          translationFooter={
            aiTranslateEnabled ? (
              <>
                <TranslationNote
                  status={translation.status}
                  showing={translation.showing}
                />
                <TranslateToggle
                  status={translation.status}
                  showing={translation.showing}
                  hasTranslation={ws.hasTranslation}
                  onTranslate={() => void translation.translate()}
                  onToggle={translation.toggle}
                  targetLanguage={translationTargetLanguage}
                />
              </>
            ) : null
          }
          resultCorner={
            v.canReply ? (
              <HoverHint
                align="end"
                label={t("workspace_reply")}
                shortcut={REPLY_SHORTCUT}
              >
                <button
                  type="button"
                  aria-label={t("workspace_reply")}
                  aria-keyshortcuts={ariaKeyShortcuts(
                    REPLY_SHORTCUT,
                    isMacPlatform(),
                  )}
                  onClick={openReply}
                  className="surface-float text-muted-foreground hover:text-foreground pointer-events-auto shrink-0 rounded-lg p-2 transition-colors"
                >
                  <ReplyIcon className="h-4 w-4" />
                </button>
              </HoverHint>
            ) : undefined
          }
          showTranslation={translation.showing}
        />
        <div className="flex gap-2">
          <ResultActions
            onDownload={ws.triggerDownload}
            onCopy={() => void handleCopy()}
            copied={copied}
            disabled={v.loading}
          />
          <ResetButton onClick={resetAndRefocus} />
        </div>
      </div>
    );
  }

  const resultsOnTop = s.mode === "verify";
  const results = <WorkspaceResults {...resultProps} onRemedy={handleRemedy} />;

  return (
    <div
      className={`flex h-full flex-col gap-3 ${hideForAutoRun ? "pointer-events-none opacity-0" : ""}`}
      aria-busy={hideForAutoRun || undefined}
    >
      <WorkspaceInput
        ws={ws}
        verifyPair={verifyPair}
        aboveCard={resultsOnTop ? results : undefined}
        onClearText={clearText}
        onToolsReady={onToolsReady}
        cardHeader={
          s.mode === "encrypt" ? (
            <>
              <Block className="rounded-t-xl focus-within:shadow-[inset_0_0_0_1px_rgb(79_193_133/0.35)]">
                <RecipientPicker
                  inline
                  // cmdk consumes Escape before document; hand it to the message box.
                  onEscapeExhausted={focusMessageBox}
                  passwordArmed={ws.passwordReady}
                  label={t("workspace_recipients_label")}
                  // Sign-only keys can't be encrypted to; legacy (undefined) assumed encryptable.
                  contacts={contacts.filter(
                    (c) => c.usableForEncryption !== false,
                  )}
                  myKeys={myKeys}
                  selectedKeyIds={s.recipientIds}
                  recentKeyIds={recentRecipients}
                  onChange={(ids) => dispatch({ type: "recipients", ids })}
                  emptyText={t("workspace_no_contacts_yet")}
                  emptyAction={onNavigateToKeys}
                  emptyActionLabel={t("workspace_add_a_contact")}
                />
              </Block>
              {myKeys.length > 0 && (
                <Block
                  className="flex min-h-9 items-center gap-2.5 py-1 pr-2.5 pl-3"
                  title={signBlockedReason}
                >
                  {!signBlockedReason && !alsoSign ? null : signer &&
                    !signBlockedReason &&
                    signKeyChoices.length > 1 ? (
                    <KeySelector
                      inline
                      label={t("workspace_sign_with")}
                      keys={signKeyChoices}
                      selectedKeyId={signer.keyId}
                      onSelect={ws.selectPrivateKey}
                    />
                  ) : signer && !signBlockedReason ? (
                    <>
                      <KeyAvatar fingerprint={signer.keyId} size={16} />
                      <span className="min-w-0 flex-1 truncate text-sm">
                        {signerName.name}
                        {signerName.detail && (
                          <span className="text-muted-foreground ml-1.5 text-xs">
                            {signerName.detail}
                          </span>
                        )}
                      </span>
                    </>
                  ) : (
                    <span className="text-muted-foreground min-w-0 flex-1 truncate text-xs">
                      {signBlockedReason}
                    </span>
                  )}
                  <label
                    className={cn(
                      "text-muted-foreground flex items-center gap-2 text-xs font-medium",
                      !signBlockedReason && !alsoSign
                        ? "flex-1 justify-between"
                        : "shrink-0",
                    )}
                  >
                    {t("common_sign")}
                    <Switch
                      size="sm"
                      // Off while it can't happen: the message goes unsigned.
                      checked={alsoSign && signBlockedReason === undefined}
                      onCheckedChange={setAlsoSign}
                      disabled={signBlockedReason !== undefined}
                    />
                  </label>
                </Block>
              )}
            </>
          ) : signerInHeader ? (
            <Block className="flex min-h-9 items-center gap-2 py-1 pr-1.5 pl-3">
              <span className="text-muted-foreground shrink-0 text-xs font-medium">
                {t("workspace_sign_with")}
              </span>
              <KeySelector
                inline
                label={t("workspace_sign_with")}
                keys={signKeyChoices}
                selectedKeyId={ws.selectedKeyId}
                onSelect={ws.selectPrivateKey}
              />
            </Block>
          ) : undefined
        }
        composeTranslate={
          aiTranslateEnabled
            ? {
                status: composeTranslation.status,
                targetLanguage: composeTranslation.targetLanguage,
                onTranslate: (language) =>
                  void composeTranslation.translate(language),
                onUndo: composeTranslation.undo,
                canUndo: composeTranslation.canUndo,
              }
            : undefined
        }
      />

      <div className="space-y-3">
        {s.mode === "encrypt" && encryptEngine === "ssh" && (
          <p className="text-muted-foreground pl-2 text-xs">
            {t("workspace_age_message_note")}
          </p>
        )}

        <SignKeyPickers
          ws={ws}
          v={v}
          signerInHeader={signerInHeader}
          signKeyChoices={signKeyChoices}
          decryptKeyChoices={decryptKeyChoices}
        />

        {s.mode === "encrypt" && (
          <EncryptOptions
            ws={ws}
            encryptEngine={encryptEngine}
            selfExcluded={selfExcluded}
          />
        )}

        <PasswordPrompt
          ws={ws}
          inputRef={passwordInputRef}
          busy={v.loading}
          busyLabel={showLoadingLabel}
        />

        {!resultsOnTop && results}

        <RunNotices ws={ws} setComposedText={setComposedText} />

        <MainActions
          ws={ws}
          v={v}
          busyLabel={showLoadingLabel}
          copied={copied}
          onCopy={() => void handleCopy()}
          onSaveCrx={() => void saveCrx()}
          onRun={runMain}
          onReset={resetAndRefocus}
        />
      </div>

      {/* Mounted when open so `useSlideOver`'s Escape stack sees it. */}
      {s.passwordDialogOpen && (
        <MessagePasswordPage
          onSet={(password) => dispatch({ type: "password-set", password })}
          onCancel={() => dispatch({ type: "password-dialog", open: false })}
        />
      )}
    </div>
  );
}
