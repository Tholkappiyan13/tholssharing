import { useEffect, useState } from "react";
import type React from "react";
import PdfPreview from "./components/PdfPreview";
import { createVaultKeySetup, unlockVaultWithPassphrase, recoverVaultKey, encryptFileWithPerFileKey, decryptFileBytes, decryptFileWithPerFileKey, createShareSecret, createShareKeyEnvelope, decryptSharedFile } from "./lib/vault-crypto";
import type { VaultKeyEnvelope, RecoveryKeyEnvelope, PerFileKeyMetadata, ShareKeyEnvelope } from "./lib/vault-crypto";
import {
  Archive, ArrowDownToLine, ArrowUpRight, Clock3, FileImage, FileText,
  FolderClosed, HardDrive, LockKeyhole, Plus, Search, ShieldCheck,
  Share2, Shield, Sparkles, UploadCloud, MoreHorizontal, Pencil, Trash2, Link2
} from "lucide-react";

type Section = "overview" | "documents" | "temporary" | "shared" | "security";

const navItems: { id: Section; label: string; icon: typeof Archive }[] = [
  { id: "overview", label: "Overview", icon: Archive },
  { id: "documents", label: "My documents", icon: FolderClosed },
  { id: "temporary", label: "Temporary files", icon: Clock3 },
  { id: "shared", label: "Shared with others", icon: Share2 },
  { id: "security", label: "Security", icon: ShieldCheck },
];



function VaultDashboard({ onSignOut }: { onSignOut: () => void }) {
  const [active, setActive] = useState<Section>("overview");
  const [overview, setOverview] = useState<{counts:{permanent:number;temporary:number;shared:number};recent:Array<{id:string;file_name:string;category:string|null;mime_type:string;size_bytes:number;created_at:string}>} | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [temporaryQuery, setTemporaryQuery] = useState("");
  const [temporarySort, setTemporarySort] = useState("newest");
  const [files, setFiles] = useState<Array<{id:string;file_name:string;category:string|null;mime_type:string;size_bytes:number;created_at:string}>>([]);
  const [filesLoading, setFilesLoading] = useState(false);
  const [filesLoaded, setFilesLoaded] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [fileMessage, setFileMessage] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [categoryFilter, setCategoryFilter] = useState("All");
  const [sortOrder, setSortOrder] = useState("newest");
  const [editTarget, setEditTarget] = useState<{id:string;file_name:string;category:string|null} | null>(null);
  const [editName, setEditName] = useState("");
  const [editCategory, setEditCategory] = useState("Personal");
  const [savingDetails, setSavingDetails] = useState(false);
  const [temporaryFiles, setTemporaryFiles] = useState<Array<{id:string;file_name:string;mime_type:string;size_bytes:number;created_at:string;expires_at:string}>>([]);
  const [temporaryLoading, setTemporaryLoading] = useState(false);
  const [temporaryLoaded, setTemporaryLoaded] = useState(false);
  const [temporarySelection, setTemporarySelection] = useState<File | null>(null);
  const [expiryHours, setExpiryHours] = useState("24");
  const [temporaryUploading, setTemporaryUploading] = useState(false);
  const [preview, setPreview] = useState<{fileName:string;mimeType:string;url?:string;text?:string;pdfData?:ArrayBuffer} | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [shares, setShares] = useState<any[]>([]);
  const [shareTarget, setShareTarget] = useState<{id:string;file_name:string}|null>(null);
  const [shareUrl, setShareUrl] = useState("");
  const [copyFeedback, setCopyFeedback] = useState("");
  const [shareError, setShareError] = useState("");
  const [shareExpiry, setShareExpiry] = useState("24");
  const [shareView, setShareView] = useState(true);
  const [shareDownload, setShareDownload] = useState(false);
  const [shareLimit, setShareLimit] = useState("");
  const [vaultKeyStatus, setVaultKeyStatus] = useState<{initialized:boolean;version:number|null;createdAt:string|null} | null>(null);
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [recoveryInput, setRecoveryInput] = useState("");
  const [recoveryKeyOnce, setRecoveryKeyOnce] = useState("");
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [securityBusy, setSecurityBusy] = useState(false);
  const [securityMessage, setSecurityMessage] = useState("");
  const [storageStatus, setStorageStatus] = useState<{connected:{d1:boolean;r2:boolean};d1:{estimatedBytes:number;files:number;shares:number;auditEvents:number};r2:{bytes:number;objects:number};measuredAt:string} | null>(null);
  const [storageLoading, setStorageLoading] = useState(false);
  const [storageError, setStorageError] = useState("");
  const [storageDetailsOpen, setStorageDetailsOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const current = navItems.find((item) => item.id === active) ?? navItems[0];

  async function copyToClipboard(value:string, label:string) {
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value);
      else { const field=document.createElement("textarea"); field.value=value; field.style.position="fixed"; field.style.opacity="0"; document.body.appendChild(field); field.select(); const copied=document.execCommand("copy"); field.remove(); if(!copied) throw new Error("Copy was blocked by this browser."); }
      setCopyFeedback(label+" copied"); window.setTimeout(()=>setCopyFeedback(""),2200);
    } catch { setCopyFeedback("Unable to copy — select and copy the text."); }
  }

  async function loadStorageStatus() {
    setStorageLoading(true); setStorageError("");
    try {
      const response = await fetch("/api/vault/storage-status", {credentials:"same-origin",cache:"no-store"});
      const data = await response.json() as {connected:{d1:boolean;r2:boolean};d1:{estimatedBytes:number;files:number;shares:number;auditEvents:number};r2:{bytes:number;objects:number};measuredAt:string;error?:string};
      if (!response.ok) throw new Error(data.error || "Storage status unavailable.");
      setStorageStatus(data);
    } catch(error) { setStorageStatus(null); setStorageError(error instanceof Error ? error.message : "Storage status unavailable."); }
    finally { setStorageLoading(false); }
  }
  function formatStorage(bytes:number) { if(bytes<1024)return bytes+" B"; if(bytes<1048576)return (bytes/1024).toFixed(1)+" KB"; if(bytes<1073741824)return (bytes/1048576).toFixed(2)+" MB"; return (bytes/1073741824).toFixed(2)+" GB"; }

  async function loadOverview() {
    setOverviewLoading(true);
    try {
      const response = await fetch("/api/vault/overview", {credentials:"same-origin",cache:"no-store"});
      const data = await response.json() as {counts:{permanent:number;temporary:number;shared:number};recent:Array<{id:string;file_name:string;category:string|null;mime_type:string;size_bytes:number;created_at:string}>;error?:string};
      if (!response.ok) throw new Error(data.error || "Unable to load vault overview.");
      setOverview(data);
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Unable to load vault overview.");
    } finally { setOverviewLoading(false); }
  }

  async function loadFiles() {
    setFilesLoading(true);
    setFileMessage("");
    try {
      const response = await fetch("/api/vault/files", { credentials: "same-origin" });
      const data = await response.json() as {files?: typeof files; error?: string};
      if (!response.ok) throw new Error(data.error || "Unable to load documents.");
      setFiles(data.files ?? []);
      setFilesLoaded(true);
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Unable to load documents.");
    } finally {
      setFilesLoading(false);
    }
  }

  async function loadTemporaryFiles() {
    setTemporaryLoading(true);
    try {
      const response = await fetch("/api/vault/temporary", { credentials: "same-origin" });
      const data = await response.json() as { files?: typeof temporaryFiles; error?: string };
      if (!response.ok) throw new Error(data.error || "Unable to load temporary files.");
      setTemporaryFiles(data.files ?? []);
      setTemporaryLoaded(true);
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Unable to load temporary files.");
    } finally {
      setTemporaryLoading(false);
    }
  }

  async function uploadTemporaryFile(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!temporarySelection) return;
    setTemporaryUploading(true); setFileMessage("");
    try {
      const form = new FormData();
      form.append("file", temporarySelection);
      form.append("expiryHours", expiryHours);
      const response = await fetch("/api/vault/temporary", {method:"POST",credentials:"same-origin",body:form});
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Temporary upload failed.");
      setTemporarySelection(null);
      const picker = document.getElementById("temporary-file-picker") as HTMLInputElement | null;
      if (picker) picker.value = "";
      setFileMessage("Temporary file uploaded successfully.");
      await loadTemporaryFiles();
    } catch (error) { setFileMessage(error instanceof Error ? error.message : "Temporary upload failed."); }
    finally { setTemporaryUploading(false); }
  }

  async function loadVaultKeyStatus() {
    try {
      const response = await fetch("/api/vault/key-status", {credentials:"same-origin"});
      const data = await response.json() as {initialized:boolean;version:number|null;createdAt:string|null;error?:string};
      if (!response.ok) throw new Error(data.error || "Unable to check vault security.");
      setVaultKeyStatus(data);
    } catch(error) {
      setSecurityMessage(error instanceof Error ? error.message : "Unable to check vault security.");
    }
  }

  async function initializeVaultSecurity(event:React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSecurityBusy(true); setSecurityMessage(""); setRecoveryKeyOnce("");
    try {
      const setup = await createVaultKeySetup(vaultPassphrase);
      const response = await fetch("/api/vault/key-setup", {
        method:"POST", credentials:"same-origin",
        headers:{"content-type":"application/json"},
        body:JSON.stringify({passphraseEnvelope:setup.passphraseEnvelope,recoveryEnvelope:setup.recoveryEnvelope}),
      });
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Unable to initialize vault security.");
      setVaultKey(setup.vaultKey);
      setRecoveryKeyOnce(setup.recoveryKey);
      setVaultPassphrase("");
      await loadVaultKeyStatus();
      setSecurityMessage("Vault key created. Save the recovery key below before leaving this page.");
    } catch(error) {
      setSecurityMessage(error instanceof Error ? error.message : "Unable to initialize vault security.");
    } finally { setSecurityBusy(false); }
  }

  async function unlockVault() {
    setSecurityBusy(true); setSecurityMessage("");
    try {
      const response = await fetch("/api/vault/key-envelope", {credentials:"same-origin"});
      const data = await response.json() as {passphraseEnvelope?:VaultKeyEnvelope;recoveryEnvelope?:RecoveryKeyEnvelope;error?:string};
      if (!response.ok || !data.passphraseEnvelope || !data.recoveryEnvelope) throw new Error(data.error || "Unable to load vault key envelopes.");
      const key = recoveryInput.trim()
        ? await recoverVaultKey(recoveryInput, data.recoveryEnvelope)
        : await unlockVaultWithPassphrase(vaultPassphrase, data.passphraseEnvelope);
      setVaultKey(key);
      setVaultPassphrase(""); setRecoveryInput("");
      setSecurityMessage("Vault key unlocked in this browser session.");
    } catch {
      setSecurityMessage("Could not unlock the vault. Check your passphrase or recovery key.");
    } finally { setSecurityBusy(false); }
  }

  async function loadShares() {
    const response = await fetch("/api/vault/shares", {credentials:"same-origin"});
    const data = await response.json() as {shares?:any[];error?:string};
    if (!response.ok) throw new Error(data.error || "Unable to load shared links.");
    setShares(data.shares || []);
  }
  async function makeShare(event:React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!shareTarget) return;
    if (!vaultKey) { setShareError("Unlock your vault before creating a share link."); return; }
    setShareError("");
    try {
      // Read the wrapped DEK from the authenticated endpoint; the file bytes are ignored.
      const fileResponse = await fetch("/api/vault/files/" + shareTarget.id + "/preview", {credentials:"same-origin"});
      if (!fileResponse.ok) {
        const problem = await fileResponse.json() as {error?:string};
        throw new Error(problem.error || "Unable to read this document's encryption metadata.");
      }
      const encryptionVersion = fileResponse.headers.get("x-vault-encryption-version");
      const metadataHeader = fileResponse.headers.get("x-vault-encryption-metadata");
      if (encryptionVersion !== "2" || !metadataHeader) throw new Error("Only newly encrypted version 2 documents can be shared.");
      const metadata = JSON.parse(metadataHeader) as PerFileKeyMetadata;
      const shareSecret = createShareSecret();
      const envelope = await createShareKeyEnvelope(metadata, vaultKey, shareTarget.id, shareSecret);
      const response = await fetch("/api/vault/shares", {
        method:"POST", credentials:"same-origin", headers:{"content-type":"application/json"},
        body:JSON.stringify({
          fileId:shareTarget.id, expiresHours:Number(shareExpiry), allowView:shareView,
          allowDownload:shareDownload, maxAccessCount:shareLimit ? Number(shareLimit) : null,
          shareKeyIv:envelope.iv, shareWrappedFileKey:envelope.wrappedFileKey,
        }),
      });
      const data = await response.json() as {share?:{url:string;expires_at:string};error?:string};
      if (!response.ok || !data.share?.url) throw new Error(data.error || "Unable to create share link.");
      setShareUrl(data.share.url + "#key=" + encodeURIComponent(shareSecret));
      await loadShares();
    } catch(error) {
      setShareError(error instanceof Error ? error.message : "Unable to create secure share link.");
    }
  }
    async function revokeShare(id:string) {
    if (!window.confirm("Revoke this link immediately?")) return;
    try {
      const response = await fetch("/api/vault/shares/"+id+"/revoke",{method:"POST",credentials:"same-origin"});
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Unable to revoke link.");
      await loadShares();
    } catch(error) { setShareError(error instanceof Error ? error.message : "Unable to revoke link."); }
  }

  useEffect(() => {
    void loadVaultKeyStatus();

    void loadStorageStatus();  }, []);

  useEffect(() => {
    const refresh = window.setInterval(() => void loadStorageStatus(), 60000);
    return () => window.clearInterval(refresh);
  }, []);

  useEffect(() => {
    if (active === "overview") void loadOverview();
    if (active === "documents" && !filesLoaded) void loadFiles();
    if (active === "temporary" && !temporaryLoaded) void loadTemporaryFiles();
    if (active === "shared") void loadShares().catch(error => setShareError(error instanceof Error ? error.message : "Unable to load links."));
    if (active === "security") void loadVaultKeyStatus();
  }, [active, filesLoaded, temporaryLoaded]);

  async function uploadSelectedFile(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedFile) { setFileMessage("Choose a file first."); return; }
    if (!vaultKey) { setFileMessage("Unlock vault security before uploading."); setActive("security"); return; }
    setUploading(true);
    setFileMessage("");
    try {
      const fileId = crypto.randomUUID();
      const encrypted = await encryptFileWithPerFileKey(await selectedFile.arrayBuffer(), vaultKey, fileId);
      const form = new FormData();
      form.append("file", new Blob([encrypted.ciphertext], { type: "application/octet-stream" }), "encrypted.bin");
      form.append("fileId", fileId);
      form.append("fileName", selectedFile.name);
      form.append("mimeType", selectedFile.type || "application/octet-stream");
      form.append("originalSize", String(selectedFile.size));
      form.append("iv", encrypted.iv);
      form.append("encryptionMetadata", JSON.stringify(encrypted.metadata));
      const response = await fetch("/api/vault/files", {
        method: "POST",
        credentials: "same-origin",
        body: form,
      });
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Upload failed.");
      setSelectedFile(null);
      const picker = document.getElementById("vault-file-picker") as HTMLInputElement | null;
      if (picker) picker.value = "";
      setFileMessage("Encrypted upload successful. The browser encrypted your file before it reached storage.");
      await loadFiles();
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Upload failed.");
    } finally {
      setUploading(false);
    }
  }

  function openEditDocument(file: {id:string;file_name:string;category:string|null}) {
    setEditTarget(file); setEditName(file.file_name); setEditCategory(file.category || "Personal");
  }

  async function saveDocumentDetails(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editTarget || !editName.trim()) return;
    setSavingDetails(true);
    try {
      const response = await fetch("/api/vault/files/" + editTarget.id, {
        method:"PATCH", credentials:"same-origin", headers:{"content-type":"application/json"},
        body:JSON.stringify({fileName:editName.trim(),category:editCategory}),
      });
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Unable to update document.");
      setEditTarget(null); setFileMessage("Document details updated."); await loadFiles();
    } catch (error) { setFileMessage(error instanceof Error ? error.message : "Unable to update document."); }
    finally { setSavingDetails(false); }
  }

  const visibleFiles = files
    .filter((file) => categoryFilter === "All" || (file.category || "Personal") === categoryFilter)
    .filter((file) => file.file_name.toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a,b) => sortOrder === "name" ? a.file_name.localeCompare(b.file_name) : sortOrder === "oldest" ? a.created_at.localeCompare(b.created_at) : b.created_at.localeCompare(a.created_at));

  async function deleteDocument(file: {id:string;file_name:string}) {
    if (!window.confirm("Permanently delete " + file.file_name + "? This cannot be undone.")) return;
    try {
      const response = await fetch("/api/vault/files/" + file.id, {method:"DELETE",credentials:"same-origin"});
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Delete failed.");
      setFileMessage("Document deleted."); await loadFiles();
    } catch (error) { setFileMessage(error instanceof Error ? error.message : "Delete failed."); }
  }
  async function deleteTemporaryFile(file: {id:string;file_name:string}) {
    if (!window.confirm("Permanently delete " + file.file_name + "? This cannot be undone.")) return;
    try {
      const response = await fetch("/api/vault/files/" + file.id, {method:"DELETE",credentials:"same-origin"});
      const data = await response.json() as {error?:string};
      if (!response.ok) throw new Error(data.error || "Delete failed.");
      setFileMessage("Temporary file deleted.");
      await loadTemporaryFiles();
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Delete failed.");
    }
  }

  async function previewFile(file: {id:string;file_name:string;mime_type:string}) {
    setPreviewLoading(true);
    setFileMessage("");
    try {
      const response = await fetch(`/api/vault/files/${file.id}/preview`, {credentials:"same-origin"});
      if (!response.ok) {
        const data = await response.json() as {error?:string};
        throw new Error(data.error || "Preview could not be opened.");
      }
      if (response.headers.get("x-vault-storage-mode") === "temporary-plaintext") {
        const plainBlob = await response.blob();
        if (file.mime_type === "text/plain") {
          setPreview({fileName:file.file_name,mimeType:file.mime_type,text:await plainBlob.text()});
        } else if (file.mime_type === "application/pdf") {
          setPreview({fileName:file.file_name,mimeType:file.mime_type,pdfData:await plainBlob.arrayBuffer()});
        } else {
          setPreview({fileName:file.file_name,mimeType:file.mime_type,url:URL.createObjectURL(plainBlob)});
        }
        return;
      }
      const key = vaultKey;
      if (!key) {
        setActive("security");
        setFileMessage("Unlock vault security before previewing permanent documents.");
        return;
      }
      const returnedFileId = response.headers.get("x-vault-file-id");
      const iv = response.headers.get("x-vault-iv");
      const encryptionVersion = response.headers.get("x-vault-encryption-version");
      if (returnedFileId !== file.id || !iv || !encryptionVersion) throw new Error("Encrypted file metadata did not match this document.");
      const ciphertext = await response.arrayBuffer();
      let plaintext: ArrayBuffer;
      if (encryptionVersion === "2") {
        const metadataHeader = response.headers.get("x-vault-encryption-metadata");
        if (!metadataHeader) throw new Error("Per-document encryption metadata is missing.");
        const metadata = JSON.parse(metadataHeader) as PerFileKeyMetadata;
        plaintext = await decryptFileWithPerFileKey(ciphertext, iv, metadata, key, file.id);
      } else if (encryptionVersion === "1") {
        plaintext = await decryptFileBytes(ciphertext, iv, key, file.id);
      } else {
        throw new Error("This document uses an unsupported encryption version.");
      }
      if (file.mime_type === "text/plain") {
        const blob = new Blob([plaintext], {type:file.mime_type});
        setPreview({fileName:file.file_name,mimeType:file.mime_type,text:await blob.text()});
      } else if (file.mime_type === "application/pdf") {
        setPreview({fileName:file.file_name,mimeType:file.mime_type,pdfData:plaintext});
      } else {
        const blob = new Blob([plaintext], {type:file.mime_type});
        setPreview({fileName:file.file_name,mimeType:file.mime_type,url:URL.createObjectURL(blob)});
      }
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Preview could not be opened.");
    } finally {
      setPreviewLoading(false);
    }
  }

  useEffect(() => () => { if (preview?.url) URL.revokeObjectURL(preview.url); }, [preview?.url]);

  async function downloadFile(file: {id:string;file_name:string}) {
    try {
      const response = await fetch(`/api/vault/files/${file.id}/download`, { credentials: "same-origin" });
      if (!response.ok) {
        const data = await response.json() as {error?:string};
        throw new Error(data.error || "Download failed.");
      }
      if (response.headers.get("x-vault-storage-mode") === "temporary-plaintext") {
        const plainBlob = await response.blob();
        const plainUrl = URL.createObjectURL(plainBlob);
        const plainAnchor = document.createElement("a");
        plainAnchor.href = plainUrl;
        plainAnchor.download = file.file_name;
        plainAnchor.click();
        window.setTimeout(() => URL.revokeObjectURL(plainUrl), 1000);
        return;
      }
      const key = vaultKey;
      if (!key) {
        setActive("security");
        setFileMessage("Unlock vault security before downloading permanent documents.");
        return;
      }
      const returnedFileId = response.headers.get("x-vault-file-id");
      const iv = response.headers.get("x-vault-iv");
      const encryptionVersion = response.headers.get("x-vault-encryption-version");
      if (returnedFileId !== file.id || !iv || !encryptionVersion) throw new Error("Encrypted file metadata did not match this document.");
      const ciphertext = await response.arrayBuffer();
      let plaintext: ArrayBuffer;
      if (encryptionVersion === "2") {
        const metadataHeader = response.headers.get("x-vault-encryption-metadata");
        if (!metadataHeader) throw new Error("Per-document encryption metadata is missing.");
        const metadata = JSON.parse(metadataHeader) as PerFileKeyMetadata;
        plaintext = await decryptFileWithPerFileKey(ciphertext, iv, metadata, key, file.id);
      } else if (encryptionVersion === "1") {
        plaintext = await decryptFileBytes(ciphertext, iv, key, file.id);
      } else {
        throw new Error("This document uses an unsupported encryption version.");
      }
      const blob = new Blob([plaintext]);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = file.file_name;
      anchor.click();
      URL.revokeObjectURL(objectUrl);
    } catch (error) {
      setFileMessage(error instanceof Error ? error.message : "Download failed.");
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#" onClick={() => setActive("overview")}>
          <span className="brand-mark"><Shield size={21} strokeWidth={2.3} /></span>
          <span><strong>TholsVault</strong><small>PERSONAL DIGITAL LOCKER</small></span>
        </a>
        <div className="side-label">WORKSPACE</div>
        <nav className="nav-list">
          {navItems.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-item ${active === id ? "active" : ""}`} onClick={() => setActive(id)}>
              <Icon size={18} /><span>{label}</span>
              {id === "temporary" && <span className="nav-dot" />}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <section className="storage-card" aria-label="Storage status">
            <div className="storage-card-heading"><div className="storage-icon"><HardDrive size={17}/></div><strong>Storage</strong><button type="button" className="storage-refresh" onClick={()=>void loadStorageStatus()} aria-label="Refresh storage status" disabled={storageLoading}>↻</button></div>
            <div className="connection-line"><span className={storageStatus?.connected.d1 ? "connection-dot online" : "connection-dot offline"}/><span>D1 database</span><strong>{storageStatus?.connected.d1 ? "Connected" : storageLoading ? "Checking" : "Offline"}</strong></div>
            <div className="connection-line"><span className={storageStatus?.connected.r2 ? "connection-dot online" : "connection-dot offline"}/><span>R2 storage</span><strong>{storageStatus?.connected.r2 ? "Connected" : storageLoading ? "Checking" : "Offline"}</strong></div>
            <div className="storage-usage"><span>R2 used</span><strong>{storageStatus ? formatStorage(storageStatus.r2.bytes) : "—"}</strong></div>
            <div className="storage-usage"><span>D1 metadata*</span><strong>{storageStatus ? formatStorage(storageStatus.d1.estimatedBytes) : "—"}</strong></div>
            <small>{storageStatus ? storageStatus.r2.objects + " stored objects" : storageError || "Checking storage…"}</small>
            <small className="storage-footnote">*Estimated app metadata size, not Cloudflare's billed D1 size.</small>
          </section>
          <div className="profile-row profile-menu-wrap">
            <div className="avatar">T</div><div><strong>My vault</strong><small>Personal account</small></div>
            <button type="button" className="profile-menu-button" aria-label="Account menu" aria-expanded={profileMenuOpen} onClick={event=>{event.stopPropagation();setProfileMenuOpen(value=>!value);}}><MoreHorizontal size={19}/></button>
            {profileMenuOpen && <div className="profile-menu">
              <button type="button" onClick={event=>{event.stopPropagation();setProfileMenuOpen(false);setActive("security");}}><LockKeyhole size={14}/> Security</button>
              <button type="button" onClick={event=>{event.stopPropagation();setProfileMenuOpen(false);void loadStorageStatus();}}><HardDrive size={14}/> Refresh storage</button>
              <button type="button" onClick={event=>{event.stopPropagation();setProfileMenuOpen(false);onSignOut();}}><ArrowUpRight size={14}/> Sign out</button>
            </div>}
          </div>
        </div>
      </aside>

      <main className="main-area" onClick={()=>{if(profileMenuOpen)setProfileMenuOpen(false);}}>
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> {current?.label}</div>
          <div className="top-actions">
            <button type="button" className="secure-indicator storage-indicator-button" aria-label="Show database and storage details" aria-expanded={storageDetailsOpen} onClick={(event)=>{event.stopPropagation();setStorageDetailsOpen(value=>!value);}}><span className={storageStatus?.connected.d1 && storageStatus?.connected.r2 ? "online" : "offline"} /> {storageStatus?.connected.d1 && storageStatus?.connected.r2 ? "Storage connected" : storageLoading ? "Checking storage" : "Storage issue"}</button>
            <button className="icon-button" aria-label="Security" onClick={() => setActive("security")}><LockKeyhole size={17} /></button>
            <button className="signout-button" onClick={onSignOut}>Sign out</button><div className="avatar small-avatar">T</div>
          </div>
        </header>

        {storageDetailsOpen && <div className="storage-details-backdrop" role="presentation" onMouseDown={(event)=>{if(event.target===event.currentTarget)setStorageDetailsOpen(false);}}>
          <section className="storage-details-dialog" role="dialog" aria-modal="true" aria-labelledby="storage-details-title">
            <div className="storage-details-title-row"><div><div className="eyebrow">LIVE CONNECTION STATUS</div><h2 id="storage-details-title">Database & storage</h2></div><button type="button" className="storage-details-close" aria-label="Close storage details" onClick={()=>setStorageDetailsOpen(false)}>×</button></div>
            {storageLoading && !storageStatus ? <p>Checking Cloudflare resources…</p> : storageError && !storageStatus ? <p className="storage-details-error">{storageError}</p> : <>
              <div className="storage-detail-item"><div><span className={storageStatus?.connected.d1?"connection-dot online":"connection-dot offline"}/><strong>D1 database</strong></div><b>{storageStatus?.connected.d1?"Connected":"Offline"}</b></div>
              <div className="storage-detail-metrics"><div><small>Estimated metadata</small><strong>{storageStatus?formatStorage(storageStatus.d1.estimatedBytes):"—"}</strong></div><div><small>Documents</small><strong>{storageStatus?.d1.files ?? "—"}</strong></div><div><small>Share links</small><strong>{storageStatus?.d1.shares ?? "—"}</strong></div><div><small>Audit events</small><strong>{storageStatus?.d1.auditEvents ?? "—"}</strong></div></div>
              <div className="storage-detail-item"><div><span className={storageStatus?.connected.r2?"connection-dot online":"connection-dot offline"}/><strong>R2 object storage</strong></div><b>{storageStatus?.connected.r2?"Connected":"Offline"}</b></div>
              <div className="storage-detail-metrics"><div><small>Space used</small><strong>{storageStatus?formatStorage(storageStatus.r2.bytes):"—"}</strong></div><div><small>Stored objects</small><strong>{storageStatus?.r2.objects ?? "—"}</strong></div></div>
              <p className="storage-details-note">D1 metadata size is an application estimate, not Cloudflare's billed database size. R2 usage reflects stored object bytes.</p>
              {storageStatus?.measuredAt && <p className="storage-details-updated">Last checked: {new Date(storageStatus.measuredAt).toLocaleString()}</p>}
            </>}
            <div className="storage-details-actions"><button type="button" className="subtle-button" onClick={()=>void loadStorageStatus()} disabled={storageLoading}>↻ {storageLoading?"Refreshing…":"Refresh details"}</button><button type="button" className="primary-button" onClick={()=>setStorageDetailsOpen(false)}>Done</button></div>
          </section>
        </div>}
        <div className="page-content">
          {active === "overview" ? (
            <>
              <section className="overview-heading">
                <div><div className="eyebrow">WORKSPACE</div><h1>Overview</h1><p>Your vault at a glance.</p></div>
                <button className="primary-button" onClick={()=>setActive("documents")}><Plus size={16}/> Add document</button>
              </section>

              <section className="stats-grid">
                <div className="stat-card"><div className="stat-icon blue"><FolderClosed size={19} /></div><span>Permanent documents</span><strong>{overviewLoading && !overview ? "…" : overview?.counts.permanent ?? 0}</strong><small>Encrypted documents in your vault</small></div>
                <div className="stat-card"><div className="stat-icon purple"><Clock3 size={19} /></div><span>Temporary files</span><strong>{overviewLoading && !overview ? "…" : overview?.counts.temporary ?? 0}</strong><small>Active · auto-expiring uploads</small></div>
                <div className="stat-card"><div className="stat-icon green"><Share2 size={19} /></div><span>Active shared links</span><strong>{overviewLoading && !overview ? "…" : overview?.counts.shared ?? 0}</strong><small>Unexpired links you control</small></div>
              </section>

              <section className="content-grid">
                <div className="panel documents-panel">
                  <div className="panel-heading"><div><h2>Recent documents</h2><p>Latest files in your vault</p></div><button className="text-button" onClick={() => setActive("documents")}>View all <ArrowUpRight size={15} /></button></div>
                  <div className="file-list">
                    {overview?.recent.length ? overview.recent.map((file) => <div className="file-row" key={file.id}><span className="file-icon blue"><FileText size={18} /></span><div className="file-meta"><strong>{file.file_name}</strong><small>{file.category || "Personal"} · {file.mime_type} · {(file.size_bytes/1024).toFixed(1)} KB</small></div><span className="file-date">{new Date(file.created_at).toLocaleDateString()}</span></div>) : <div className="documents-empty"><FileText size={25}/><strong>{overviewLoading ? "Loading recent documents…" : "No permanent documents yet"}</strong><span>Your latest uploaded documents will appear here.</span></div>}
                  </div>
                </div>

                <div className="right-column">
                  <div className="upload-card compact-vault-card">
                    <div className="upload-illustration"><UploadCloud size={22} /></div>
                    <h2>{overview?.counts.permanent ? "Vault secured" : "Get started"}</h2>
                    <p>{overview?.counts.permanent ? "Your files are encrypted and stored privately." : "Add your first document to the vault."}</p>
                    <button className="primary-button" onClick={() => setActive("documents")}><Plus size={17} /> {overview?.counts.permanent ? "Manage documents" : "Upload first document"}</button>
                  </div>
                  <button className="subtle-button temp-shortcut" onClick={() => setActive("temporary")}><Clock3 size={15}/> Temporary files <ArrowUpRight size={14}/></button>
                </div>
              </section>
            </>
          ) : active === "documents" ? (
            <section className="panel documents-panel" style={{padding:"28px", maxWidth:"100%"}}>
              <div className="documents-toolbar">
                <div><div className="eyebrow">YOUR PRIVATE LIBRARY</div><h2>My documents</h2><p>Manage, organize and access your stored files.</p></div>
                <button className="text-button" onClick={() => void loadFiles()}>↻ Refresh</button>
              </div>
              <form className="library-toolbar" onSubmit={uploadSelectedFile}>
                <div className="document-controls">
                  <label className="document-search"><Search size={16}/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search documents" /></label>
                  <select value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)} aria-label="Category">{["All","Personal","Identity","Education","Employment","Finance","Medical","Other"].map((category) => <option key={category}>{category}</option>)}</select>
                  <select value={sortOrder} onChange={(event) => setSortOrder(event.target.value)} aria-label="Sort"><option value="newest">Newest</option><option value="oldest">Oldest</option><option value="name">Name A–Z</option></select>
                  <input className="vault-file-input" id="vault-file-picker" type="file" accept=".pdf,.jpg,.jpeg,.png,.txt,application/pdf,image/jpeg,image/png,text/plain" onChange={(event) => setSelectedFile(event.target.files?.[0] ?? null)} />
                  <button className="primary-button compact-upload" type="button" onClick={() => document.getElementById("vault-file-picker")?.click()}><Plus size={16}/> Upload</button>
                </div>
                {selectedFile && <div className="selected-upload"><span>{selectedFile.name} · {(selectedFile.size/1024).toFixed(1)} KB</span><button className="text-button" type="button" onClick={() => {setSelectedFile(null);const picker=document.getElementById("vault-file-picker") as HTMLInputElement|null;if(picker)picker.value="";}}>Remove</button><button className="primary-button" type="submit" disabled={uploading}>{uploading?"Uploading…":"Save file"}</button></div>}
              </form>
              <div className="document-summary"><span><strong>{files.length}</strong> {files.length === 1 ? "document" : "documents"}</span><span>{filesLoading ? "Loading…" : `${visibleFiles.length} shown`}</span></div>
              {fileMessage && <p role="status" style={{padding:"10px 12px",borderRadius:"8px",background:"#f1f5f9"}}>{fileMessage}</p>}
              {filesLoading ? <p>Loading your documents…</p> : files.length === 0 ? <div className="documents-empty"><FolderClosed size={30}/><strong>Your library is empty</strong><span>Upload a document to start organizing your private vault.</span></div> : visibleFiles.length === 0 ? <div className="documents-empty"><Search size={27}/><strong>No matching documents</strong><span>Try another name or category filter.</span></div> : (
                <div className="file-list">
                  {visibleFiles.map((file) => <div className="file-row managed-file-row" key={file.id}>
                    <span className="file-icon blue"><FileText size={18} /></span>
                    <div className="file-meta"><strong>{file.file_name}</strong><small>{file.category || "Personal"} · {file.mime_type} · {(file.size_bytes / 1024).toFixed(1)} KB</small></div>
                    <div className="file-actions"><button className="text-button" title="Preview document" onClick={() => void previewFile(file)} disabled={previewLoading}><FileImage size={14}/><span>Preview</span></button><button className="text-button" title="Create share link" onClick={() => {setShareTarget({id:file.id,file_name:file.file_name});setShareUrl("");setShareError("");}}><Link2 size={14}/><span>Share</span></button><button className="text-button" title="Edit name and category" onClick={() => openEditDocument(file)}><Pencil size={14}/><span>Edit</span></button><button className="text-button" onClick={() => void downloadFile(file)}><ArrowDownToLine size={15} /><span>Download</span></button><button className="danger-icon-button" title="Delete document" onClick={() => void deleteDocument(file)}><Trash2 size={14}/></button></div>
                  </div>)}
                </div>
              )}

              {editTarget && <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setEditTarget(null); }}>
                <form className="document-modal" onSubmit={saveDocumentDetails}>
                  <div className="modal-kicker">DOCUMENT SETTINGS</div><h3>Edit document</h3><p>Update the display name and organize this file in a category.</p>
                  <label>Document name<input autoFocus maxLength={180} value={editName} onChange={(event) => setEditName(event.target.value)} required /></label>
                  <label>Category<select value={editCategory} onChange={(event) => setEditCategory(event.target.value)}>{["Personal","Identity","Education","Employment","Finance","Medical","Other"].map((category) => <option key={category}>{category}</option>)}</select></label>
                  <div className="modal-actions"><button type="button" className="text-button" onClick={() => setEditTarget(null)}>Cancel</button><button type="submit" className="primary-button" disabled={savingDetails || !editName.trim()}>{savingDetails ? "Saving…" : "Save changes"}</button></div>
                </form>
              </div>}
              <div className="placeholder-note" style={{marginTop:"20px"}}><ShieldCheck size={18} /> Test files only for now. Encryption and recovery are not implemented yet.</div>
            </section>
          ) : active === "shared" ? (
            <section className="panel documents-panel temporary-panel" style={{padding:"28px",maxWidth:"100%"}}>
              <div className="documents-toolbar">
                <div><div className="eyebrow">LINKS YOU CONTROL</div><h2>Shared with others</h2><p>Manage access to files you've shared. You can revoke any link at any time.</p></div>
                <button className="text-button" onClick={() => void loadShares().catch(error => setShareError(error instanceof Error ? error.message : "Unable to load links."))}>↻ Refresh</button>
              </div>
              {shareError && <p role="alert" className="auth-error">{shareError}</p>}
              <div className="document-summary"><span><strong>{shares.filter(share => !share.revoked_at && new Date(share.expires_at).getTime() > Date.now() && (share.max_access_count == null || share.access_count < share.max_access_count)).length}</strong> active links</span><span>{shares.length} total links</span></div>
              {!shares.length ? (
                <div className="documents-empty"><Share2 size={30}/><strong>No shared links yet</strong><span>Open My documents and select Share on a file to create your first link.</span><button className="primary-button" onClick={() => setActive("documents")}>Go to my documents</button></div>
              ) : (
                <div className="file-list">
                  {shares.map(share => {
                    const expired = new Date(share.expires_at).getTime() <= Date.now();
                    const exhausted = share.max_access_count != null && share.access_count >= share.max_access_count;
                    const status = share.revoked_at ? "Revoked" : expired ? "Expired" : exhausted ? "Limit reached" : "Active";
                    return <div className="file-row managed-file-row" key={share.id}>
                      <span className="file-icon blue"><Link2 size={18}/></span>
                      <div className="file-meta"><strong>{share.file_name}</strong><small>{share.allow_view ? "View" : ""}{share.allow_view && share.allow_download ? " · " : ""}{share.allow_download ? "Download" : ""}{share.password_protected ? " · Password protected" : ""} · {share.access_count}{share.max_access_count == null ? " accesses" : " / "+share.max_access_count+" accesses"} · Expires {new Date(share.expires_at).toLocaleString()}</small></div>
                      <span className={status === "Active" ? "share-status-active" : "share-status-inactive"}>{status}</span>
                      {!share.revoked_at && !expired && !exhausted && <button className="danger-icon-button" title="Revoke share link" onClick={() => void revokeShare(share.id)}><Trash2 size={15}/></button>}
                    </div>;
                  })}
                </div>
              )}
            </section>
          ) : active === "temporary" ? (
            <section className="panel documents-panel temporary-panel" style={{padding:"28px",maxWidth:"100%"}}>
              <div className="documents-toolbar"><div><div className="eyebrow">AUTOMATIC EXPIRY STORAGE</div><h2>Temporary files</h2><p>Files become inaccessible at expiry and are scheduled for deletion.</p></div><button className="text-button" onClick={() => void loadTemporaryFiles()}>↻ Refresh</button></div>
              <form className="library-toolbar temporary-toolbar" onSubmit={uploadTemporaryFile}>
                <div className="document-controls">
                  <label className="document-search"><Search size={16}/><input value={temporaryQuery} onChange={event=>setTemporaryQuery(event.target.value)} placeholder="Search temporary files"/></label>
                  <select value={temporarySort} onChange={event=>setTemporarySort(event.target.value)} aria-label="Sort temporary files"><option value="newest">Newest</option><option value="oldest">Oldest</option><option value="expiry">Expiring soon</option></select>
                  <label className="expiry-choice"><span>Delete after</span><select value={expiryHours} onChange={(event) => setExpiryHours(event.target.value)}><option value="1">1 hour</option><option value="24">24 hours</option><option value="72">3 days</option><option value="168">7 days</option><option value="720">30 days</option></select></label>
                  <input className="vault-file-input" id="temporary-file-picker" type="file" accept=".pdf,.jpg,.jpeg,.png,.txt,application/pdf,image/jpeg,image/png,text/plain" onChange={(event) => {setTemporarySelection(event.target.files?.[0] ?? null);setFileMessage("");}}/>
                  <button className="primary-button compact-upload" type="button" onClick={() => document.getElementById("temporary-file-picker")?.click()}><Plus size={16}/> Upload</button>
                </div>
                {temporarySelection && <div className="selected-upload"><span>{temporarySelection.name} · {(temporarySelection.size/1024).toFixed(1)} KB</span><button className="text-button" type="button" onClick={()=>{setTemporarySelection(null);const picker=document.getElementById("temporary-file-picker") as HTMLInputElement|null;if(picker)picker.value="";}}>Remove</button><button className="primary-button" type="submit" disabled={temporaryUploading}>{temporaryUploading?"Uploading…":"Save file"}</button></div>}
              </form>
              {fileMessage && <p role="status" className="temporary-message">{fileMessage}</p>}
              <div className="document-summary"><span><strong>{temporaryFiles.filter(file=>file.file_name.toLowerCase().includes(temporaryQuery.trim().toLowerCase())).length}</strong> matching files</span><span>{temporaryLoading ? "Loading…" : "Expiry enforced by server"}</span></div>
              {temporaryLoading ? <div className="documents-empty"><Clock3 size={29}/><strong>Loading temporary files…</strong></div> : temporaryFiles.length === 0 ? <div className="documents-empty"><Clock3 size={29}/><strong>No temporary files</strong><span>Upload a file here with an expiry period.</span></div> : <div className="file-list">{temporaryFiles.filter(file=>file.file_name.toLowerCase().includes(temporaryQuery.trim().toLowerCase())).sort((a,b)=>temporarySort==="expiry"?a.expires_at.localeCompare(b.expires_at):temporarySort==="oldest"?a.created_at.localeCompare(b.created_at):b.created_at.localeCompare(a.created_at)).map((file) => <div className="file-row managed-file-row" key={file.id}><span className="file-icon blue"><FileText size={18}/></span><div className="file-meta"><strong>{file.file_name}</strong><small>{file.mime_type} · {(file.size_bytes/1024).toFixed(1)} KB · Expires {new Date(file.expires_at).toLocaleString()}</small></div><div className="file-actions"><button className="text-button" title="Preview temporary file" onClick={() => void previewFile(file)} disabled={previewLoading}><FileImage size={14}/><span>Preview</span></button><button className="text-button" onClick={() => void downloadFile(file)}><ArrowDownToLine size={15}/><span>Download</span></button><button className="danger-icon-button" title="Delete temporary file" onClick={() => void deleteTemporaryFile(file)}><Trash2 size={14}/></button></div></div>)}</div>}
              <div className="placeholder-note" style={{marginTop:"18px"}}><ShieldCheck size={17}/> Scheduled physical deletion requires the Cloudflare Cron Trigger to be enabled.</div>
            </section>
          ) : active === "security" ? (
            <section className="panel documents-panel" style={{padding:"28px",maxWidth:"100%"}}>
              <div className="documents-toolbar"><div><div className="eyebrow">SECURITY</div><h2>Vault security</h2><p>Manage your encryption key and recovery options.</p></div><button className="text-button" onClick={() => void loadVaultKeyStatus()}>↻ Refresh</button></div>
              <div className="placeholder-note"><ShieldCheck size={18}/> Security is for creating and unlocking your encryption key. Upload documents from the My documents section.</div>
              <button className="primary-button" type="button" style={{marginTop:14}} onClick={() => setActive("documents")}><UploadCloud size={17}/> Go to document uploads</button>
              {vaultKeyStatus === null ? (
                <p style={{marginTop:20}}>Checking vault security status…</p>
              ) : vaultKeyStatus.initialized ? (
                <div style={{marginTop:22}}>
                  <div className="document-summary"><span>Vault key setup</span><strong>{vaultKey ? "Unlocked in this session" : "Initialized · Locked"}</strong></div>
                  {!vaultKey && <form className="document-modal" style={{margin:"18px 0 0",maxWidth:520}} onSubmit={event=>{event.preventDefault();void unlockVault();}}>
                    <h3>Unlock your vault</h3><p>Enter your vault passphrase, or paste your recovery key.</p>
                    <label>Vault passphrase<input type="password" autoComplete="off" value={vaultPassphrase} onChange={event=>setVaultPassphrase(event.target.value)} placeholder="Your vault passphrase"/></label>
                    <div style={{textAlign:"center",color:"#64748b",fontSize:13,margin:"8px 0"}}>OR USE RECOVERY KEY</div>
                    <label>Recovery key<input type="password" autoComplete="off" value={recoveryInput} onChange={event=>setRecoveryInput(event.target.value)} placeholder="Paste your 32-byte recovery key"/></label>
                    <button className="primary-button" type="submit" disabled={securityBusy || (!vaultPassphrase && !recoveryInput)}>{securityBusy ? "Unlocking…" : "Unlock vault key"}</button>
                  </form>}
                  {vaultKey && <div className="privacy-note" style={{marginTop:18}}><ShieldCheck size={18}/><span><strong>Vault key is unlocked</strong><small>The key remains in this page's memory and is cleared when you sign out or reload.</small></span></div>}
                </div>
              ) : (
                <form className="document-modal" style={{margin:"22px 0 0",maxWidth:560}} onSubmit={initializeVaultSecurity}>
                  <h3>Initialize vault encryption</h3><p>Create a strong passphrase. A separate recovery key will be generated once and shown only on this screen.</p>
                  <label>Vault passphrase<input type="password" autoComplete="new-password" minLength={12} maxLength={256} required value={vaultPassphrase} onChange={event=>setVaultPassphrase(event.target.value)} placeholder="At least 12 characters"/></label>
                  <button className="primary-button" type="submit" disabled={securityBusy || vaultPassphrase.length < 12}>{securityBusy ? "Creating secure key…" : "Create vault key"}</button>
                </form>
              )}
              {recoveryKeyOnce && <div className="share-link-panel" style={{marginTop:20}}>
                <strong>Save your one-time recovery key</strong><p>This key is required if you forget your passphrase. It cannot be shown again after leaving this page.</p>
                <div className="share-link-copy"><input readOnly aria-label="One-time recovery key" value={recoveryKeyOnce}/><button type="button" className="primary-button" onClick={()=>void copyToClipboard(recoveryKeyOnce,"Recovery key")}>{copyFeedback==="Recovery key copied"?"Copied ✓":"Copy key"}</button></div>
                <small>Store it somewhere safe and separate from your vault passphrase. Do not share it.</small>
              </div>}
              {securityMessage && <p role="status" style={{padding:"12px",borderRadius:8,background:"#f1f5f9",marginTop:16}}>{securityMessage}</p>}
              <div className="placeholder-note" style={{marginTop:20}}>Permanent documents are encrypted in your browser before storage.</div>
            </section>
          ) : (
            <section className="section-placeholder">
              <div className="placeholder-icon"><current.icon size={28} /></div>
              <div className="eyebrow">THOLSVault WORKSPACE</div>
              <h1>{current?.label}</h1>
              <p>This area is part of the TholsVault foundation. We'll connect it to secure Cloudflare services in the next development steps.</p>
              <div className="placeholder-note"><ShieldCheck size={18} /> No documents or personal data have been uploaded.</div>
              <button className="subtle-button" onClick={() => setActive("overview")}>Back to overview</button>
            </section>
          )}

          {shareTarget && <div className="modal-backdrop" onMouseDown={event => {if(event.target===event.currentTarget)setShareTarget(null);}}>
            <form className="document-modal" onSubmit={makeShare}>
              <div className="modal-kicker">SECURE FILE SHARING</div><h3>Create share link</h3><p>Share only <strong>{shareTarget.file_name}</strong>.</p>
              <label>Expires after<select value={shareExpiry} onChange={event=>setShareExpiry(event.target.value)}><option value="1">1 hour</option><option value="24">24 hours</option><option value="72">3 days</option><option value="168">7 days</option><option value="720">30 days</option></select></label>
              <label className="share-permission"><input type="checkbox" checked={shareView} onChange={event=>setShareView(event.target.checked)}/><span><strong>Allow viewing</strong><small>Recipient can preview this file in their browser.</small></span></label>
              <label className="share-permission"><input type="checkbox" checked={shareDownload} onChange={event=>setShareDownload(event.target.checked)}/><span><strong>Allow downloading</strong><small>Recipient can save a copy of this file.</small></span></label>
              <label>Maximum accesses (optional)<input type="number" min="1" max="10000" value={shareLimit} onChange={event=>setShareLimit(event.target.value)} placeholder="Unlimited"/></label>
              {shareError && <p className="auth-error">{shareError}</p>}
              {shareUrl && <div className="share-link-panel"><strong>Share link created</strong><p>Copy this link and send it to the recipient.</p><div className="share-link-copy"><input aria-label="Share link" readOnly value={shareUrl}/><button type="button" className="primary-button" onClick={()=>void copyToClipboard(shareUrl,"Share link")}>{copyFeedback==="Share link copied"?"Copied ✓":"Copy link"}</button></div><small><LockKeyhole size={12}/> The full link is shown only once.</small>{copyFeedback && <small role="status" className="copy-feedback">{copyFeedback}</small>}</div>}
              <div className="modal-actions"><button type="button" className="text-button" onClick={()=>setShareTarget(null)}>Close</button><button type="submit" className="primary-button" disabled={!!shareUrl || (!shareView && !shareDownload)}>Create link</button></div>
            </form>
          </div>}
          {preview && <div className="preview-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setPreview(null); }}>
                <section className="preview-modal" role="dialog" aria-modal="true" aria-label="Document preview">
                  <header className="preview-header"><div><strong>{preview.fileName}</strong><small>{preview.mimeType}</small></div><div className="preview-header-actions"><button className="text-button" onClick={() => { const link=document.createElement("a"); if(preview.url){link.href=preview.url;} else {const blob=new Blob([preview.pdfData || preview.text || ""],{type:preview.mimeType});link.href=URL.createObjectURL(blob);link.download=preview.fileName;link.click();window.setTimeout(()=>URL.revokeObjectURL(link.href),1000);return;} link.download=preview.fileName;link.click(); }}> <ArrowDownToLine size={15}/> Download</button><button className="preview-close" onClick={() => setPreview(null)} aria-label="Close preview">×</button></div></header>
                  <div className="preview-content">
                    {preview.mimeType === "application/pdf" && preview.pdfData && <PdfPreview data={preview.pdfData} fileName={preview.fileName}/>}
                    {(preview.mimeType === "image/jpeg" || preview.mimeType === "image/png") && preview.url && <img src={preview.url} alt={preview.fileName}/>}
                    {preview.mimeType === "text/plain" && <pre>{preview.text}</pre>}
                  </div>
                </section>
              </div>}

          {(vaultKeyStatus === null || !vaultKey || !!recoveryKeyOnce) && (
            <div className="vault-gate" role="dialog" aria-modal="true" aria-labelledby="vault-gate-title">
              <form className="vault-gate-card" onSubmit={event=>{event.preventDefault();if(vaultKeyStatus?.initialized)void unlockVault();else void initializeVaultSecurity(event);}}>
                <div className="auth-mark"><LockKeyhole size={25}/></div>
                <div className="auth-eyebrow">THOLSVault SECURITY</div>
                <h2 id="vault-gate-title">{vaultKeyStatus === null ? "Checking vault…" : recoveryKeyOnce ? "Save your recovery key" : vaultKeyStatus.initialized ? "Unlock your vault" : "Secure your vault"}</h2>
                {vaultKeyStatus === null ? <p>Preparing your private workspace.</p> : recoveryKeyOnce ? <>
                  <p>Keep this recovery key somewhere safe. It is shown only once.</p>
                  <input aria-label="Recovery key" readOnly value={recoveryKeyOnce}/>
                  <button type="button" className="primary-button" onClick={()=>void copyToClipboard(recoveryKeyOnce,"Recovery key")}>{copyFeedback==="Recovery key copied"?"Copied ✓":"Copy recovery key"}</button>
                  <button type="button" className="auth-submit" onClick={()=>setRecoveryKeyOnce("")}>I've saved it — continue</button>
                </> : vaultKeyStatus.initialized ? <>
                  <p>Enter your vault passphrase to access encrypted documents.</p>
                  <label>Vault passphrase<input type="password" autoComplete="current-password" autoFocus value={vaultPassphrase} onChange={event=>setVaultPassphrase(event.target.value)} placeholder="Vault passphrase"/></label>
                  <label>Recovery key <input type="password" autoComplete="off" value={recoveryInput} onChange={event=>setRecoveryInput(event.target.value)} placeholder="Optional recovery key"/></label>
                  <button className="auth-submit" type="submit" disabled={securityBusy || (!vaultPassphrase && !recoveryInput)}>{securityBusy?"Unlocking…":"Unlock vault"}</button>
                </> : <>
                  <p>Create a passphrase to encrypt your permanent documents.</p>
                  <label>New vault passphrase<input type="password" autoComplete="new-password" minLength={12} maxLength={256} autoFocus required value={vaultPassphrase} onChange={event=>setVaultPassphrase(event.target.value)} placeholder="At least 12 characters"/></label>
                  <button className="auth-submit" type="submit" disabled={securityBusy || vaultPassphrase.length<12}>{securityBusy?"Creating…":"Create vault key"}</button>
                </>}
                {securityMessage && <div className="auth-error" role="alert">{securityMessage}</div>}
                {vaultKeyStatus === null && <span className="gate-spinner">Please wait</span>}
              </form>
            </div>
          )}
          <footer className="footer"><span>© 2026 TholsVault</span><span><LockKeyhole size={13} /> Private by default</span><span>Built for your peace of mind</span></footer>
        </div>
      </main>
    </div>
  );
}


type SessionUser = { id: string; name: string; email: string };
type SessionResponse = { user?: SessionUser; session?: { id: string } } | null;


function PublicSharePage({token}:{token:string}) {
  const [copyFeedback] = useState("");
  const [info,setInfo]=useState<any>(null);
  const [shareSecret,setShareSecret]=useState("");
  const [message,setMessage]=useState("Loading shared file…");
  const [busy,setBusy]=useState(false);
  const [previewUrl,setPreviewUrl]=useState("");
  const [previewText,setPreviewText]=useState("");
  useEffect(()=>{
    let live=true;
    const fragment = new URLSearchParams(window.location.hash.slice(1));
    const secret = fragment.get("key") || "";
    setShareSecret(secret);
    // Remove the secret from the visible address bar after capturing it in memory.
    if (secret) window.history.replaceState(null, "", window.location.pathname + window.location.search);
    fetch("/api/share/"+token).then(async response=>{
      const data=await response.json();
      if(!response.ok) throw new Error(data.error || "This link is unavailable.");
      if(live){setInfo(data);setMessage(secret ? "" : "This link is missing its decryption key. Ask the sender to resend the complete link.");}
    }).catch(error=>{if(live)setMessage(error instanceof Error?error.message:"Unable to open link.");});
    return ()=>{live=false;};
  },[token]);
  async function access(action:"view"|"download") {
    setBusy(true);setMessage("");
    try {
      const response=await fetch("/api/share/"+token+"/"+action,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({})});
      if(!response.ok){const data=await response.json();throw new Error(data.error||"Access denied.");}
      const returnedFileId=response.headers.get("x-share-file-id");
      const fileIv=response.headers.get("x-share-file-iv");
      const keyIv=response.headers.get("x-share-key-iv");
      const wrappedFileKey=response.headers.get("x-share-wrapped-file-key");
      if(returnedFileId!==info.file.id || !fileIv || !keyIv || !wrappedFileKey || !shareSecret) throw new Error("Shared-file decryption information is incomplete.");
      const ciphertext=await response.arrayBuffer();
      const plaintext=await decryptSharedFile(ciphertext,fileIv,info.file.id,{version:1,algorithm:"AES-256-GCM",iv:keyIv,wrappedFileKey},shareSecret);
      const blob=new Blob([plaintext],{type:info.file.mime_type});
      if(action==="download"){
        const objectUrl=URL.createObjectURL(blob);
        const anchor=document.createElement("a");anchor.href=objectUrl;anchor.download=info.file.file_name;anchor.click();
        window.setTimeout(()=>URL.revokeObjectURL(objectUrl),1000);
      } else if(info.file.mime_type==="text/plain") setPreviewText(await blob.text());
      else setPreviewUrl(URL.createObjectURL(blob));
    } catch(error){setMessage(error instanceof Error?error.message:"Unable to access file.");}
    finally{setBusy(false);}
  }
  return <main className="auth-screen"><section className="auth-card">
    <div className="auth-mark"><Link2 size={26}/></div><div className="auth-eyebrow">THOLSVault SECURE SHARE</div>
    <h1 className="shared-file-title">{info?.file.file_name || "Shared file"}</h1>
    {info ? <>
      <p>{(info.file.size_bytes/1024).toFixed(1)} KB · Expires {new Date(info.expiresAt).toLocaleString()}</p>
      {message && <div className="auth-error">{message}</div>}
      <div style={{display:"flex",gap:9,flexWrap:"wrap"}}>
        {info.allowView && <button className="auth-submit" disabled={busy || !shareSecret} onClick={()=>void access("view")}>{busy?"Please wait…":"View file"}</button>}
        {info.allowDownload && <button className="auth-submit" disabled={busy || !shareSecret} onClick={()=>void access("download")}>Download</button>}
      </div>
      {previewText && <pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere",maxHeight:420,overflow:"auto"}}>{previewText}</pre>}
      {previewUrl && (info.file.mime_type==="image/jpeg" || info.file.mime_type==="image/png" ? <img src={previewUrl} alt={info.file.file_name} style={{maxWidth:"100%"}}/> : <iframe title="Shared PDF" src={previewUrl + "#toolbar=0&navpanes=0&scrollbar=0"} style={{width:"100%",height:500,border:0}}/>)}
    </> : <div className="auth-error">{message}</div>}
    <div className="auth-foot"><LockKeyhole size={14}/> Shared by a TholsVault owner</div>
  </section></main>;
}

function App() {
  const [session, setSession] = useState<SessionResponse>(null);
  const [checking, setChecking] = useState(true);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function refreshSession() {
    setChecking(true);
    try {
      const response = await fetch("/api/auth/get-session", {
        credentials: "same-origin",
        headers: { accept: "application/json" },
      });
      if (!response.ok) throw new Error("Authentication service is not ready.");
      const data = (await response.json()) as SessionResponse;
      setSession(data?.user && data?.session ? data : null);
    } catch {
      setSession(null);
      setError("Unable to connect to the sign-in service. Please try again later.");
    } finally {
      setChecking(false);
    }
  }

  useEffect(() => {
    void refreshSession();
  }, []);

  async function signIn(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/auth/sign-in/email", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const result = await response.json() as { message?: string; error?: { message?: string }; user?: SessionUser };
      if (!response.ok) throw new Error(result.message || result.error?.message || "Sign-in failed. Check your email and password.");
      await refreshSession();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    await fetch("/api/auth/sign-out", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
    });
    setSession(null);
    setPassword("");
  }

  const publicShare = window.location.pathname.match(/^\/share\/([a-f0-9]{64})\/?$/i);
  if (publicShare) return <PublicSharePage token={publicShare[1]} />;

  if (checking) {
    return <main className="auth-screen"><div className="auth-card"><div className="auth-mark"><ShieldCheck size={27} /></div><h1>TholsVault</h1><p>Checking your secure session…</p></div></main>;
  }

  if (!session?.user) {
    return (
      <main className="auth-screen">
        <form className="auth-card" onSubmit={signIn}>
          <div className="auth-mark"><ShieldCheck size={27} /></div>
          <div className="auth-eyebrow">PRIVATE DIGITAL LOCKER</div>
          <h1>Welcome back</h1>
          <p>Sign in to access your personal vault.</p>
          <label htmlFor="vault-email">Email address</label>
          <input id="vault-email" type="email" autoComplete="username" required value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" />
          <label htmlFor="vault-password">Password</label>
          <input id="vault-password" type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Your password" />
          {error && <div className="auth-error" role="alert">{error}</div>}
          <button className="auth-submit" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in securely"}</button>
          <div className="auth-foot"><LockKeyhole size={14} /> Owner access only · No public registration</div>
        </form>
      </main>
    );
  }

  return <VaultDashboard onSignOut={() => void signOut()} />;
}

export default App;
