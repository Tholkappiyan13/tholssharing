import { useState } from "react";
import {
  Archive, ArrowDownToLine, ArrowUpRight, Clock3, FileImage, FileText,
  FolderClosed, HardDrive, LockKeyhole, Plus, Search, ShieldCheck,
  Share2, Shield, Sparkles, UploadCloud, MoreHorizontal
} from "lucide-react";

type Section = "overview" | "documents" | "temporary" | "shared" | "security";

const navItems: { id: Section; label: string; icon: typeof Archive }[] = [
  { id: "overview", label: "Overview", icon: Archive },
  { id: "documents", label: "My documents", icon: FolderClosed },
  { id: "temporary", label: "Temporary files", icon: Clock3 },
  { id: "shared", label: "Shared with others", icon: Share2 },
  { id: "security", label: "Security", icon: ShieldCheck },
];

const recentFiles = [
  { name: "Aadhaar card", detail: "Identity · PDF document", date: "Not uploaded", icon: FileText, tone: "blue" },
  { name: "PAN card", detail: "Identity · PDF document", date: "Not uploaded", icon: FileText, tone: "violet" },
  { name: "Degree certificate", detail: "Education · PDF document", date: "Not uploaded", icon: FileText, tone: "amber" },
];

function App() {
  const [active, setActive] = useState<Section>("overview");
  const [query, setQuery] = useState("");
  const current = navItems.find((item) => item.id === active) ?? navItems[0];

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
          <div className="storage-card">
            <div className="storage-icon"><HardDrive size={17} /></div>
            <strong>Private storage</strong>
            <p>Your personal vault is ready to be connected.</p>
            <div className="storage-track"><span /></div>
            <small>Storage usage will appear here</small>
          </div>
          <div className="profile-row">
            <div className="avatar">T</div>
            <div><strong>My vault</strong><small>Personal account</small></div>
            <MoreHorizontal size={18} className="muted-icon" />
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> {current?.label}</div>
          <div className="top-actions">
            <div className="secure-indicator"><span /> Private workspace</div>
            <button className="icon-button" aria-label="Security"><LockKeyhole size={17} /></button>
            <div className="avatar small-avatar">T</div>
          </div>
        </header>

        <div className="page-content">
          {active === "overview" ? (
            <>
              <section className="welcome-row">
                <div>
                  <div className="eyebrow"><Sparkles size={14} /> YOUR SPACE, YOUR CONTROL</div>
                  <h1>Your documents.<br /><span>Always within reach.</span></h1>
                  <p className="welcome-copy">A secure home for important files, with temporary sharing when you need it.</p>
                </div>
                <div className="hero-art" aria-hidden="true">
                  <div className="hero-orbit orbit-one" /><div className="hero-orbit orbit-two" />
                  <div className="hero-shield"><ShieldCheck size={66} strokeWidth={1.15} /></div>
                  <div className="floating-file float-a"><FileText size={18} /></div>
                  <div className="floating-file float-b"><LockKeyhole size={17} /></div>
                </div>
              </section>

              <section className="stats-grid">
                <div className="stat-card"><div className="stat-icon blue"><FolderClosed size={19} /></div><span>Permanent documents</span><strong>—</strong><small>Waiting for storage setup</small></div>
                <div className="stat-card"><div className="stat-icon purple"><Clock3 size={19} /></div><span>Temporary files</span><strong>—</strong><small>Auto-expiring uploads</small></div>
                <div className="stat-card"><div className="stat-icon green"><Share2 size={19} /></div><span>Active shared links</span><strong>—</strong><small>Links you control</small></div>
              </section>

              <section className="content-grid">
                <div className="panel documents-panel">
                  <div className="panel-heading"><div><h2>Quick access</h2><p>Your important document categories</p></div><button className="text-button" onClick={() => setActive("documents")}>View all <ArrowUpRight size={15} /></button></div>
                  <div className="quick-categories">
                    <button onClick={() => setActive("documents")} className="category-tile"><span className="category-icon blue"><FileText size={20} /></span><strong>Identity</strong><small>Aadhaar, PAN, passport</small></button>
                    <button onClick={() => setActive("documents")} className="category-tile"><span className="category-icon amber"><Archive size={20} /></span><strong>Education</strong><small>Certificates and records</small></button>
                    <button onClick={() => setActive("documents")} className="category-tile"><span className="category-icon purple"><FileImage size={20} /></span><strong>Personal</strong><small>Other important files</small></button>
                  </div>
                  <div className="panel-heading recent-heading"><div><h2>Recent documents</h2><p>Files stored in your private locker</p></div><button className="icon-button" aria-label="More"><MoreHorizontal size={18} /></button></div>
                  <div className="file-list">
                    {recentFiles.map(({ name, detail, date, icon: Icon, tone }) => <div className="file-row" key={name}><span className={`file-icon ${tone}`}><Icon size={18} /></span><div className="file-meta"><strong>{name}</strong><small>{detail}</small></div><span className="file-date">{date}</span><span className="empty-tag">Empty</span></div>)}
                  </div>
                </div>

                <div className="right-column">
                  <div className="upload-card">
                    <div className="upload-illustration"><UploadCloud size={27} /></div>
                    <h2>Your vault starts here</h2>
                    <p>Once storage is connected, you can upload and organize your personal documents securely.</p>
                    <button className="primary-button" onClick={() => setActive("documents")}><Plus size={17} /> Explore documents</button>
                  </div>
                  <div className="temp-card">
                    <div className="temp-heading"><span className="temp-icon"><Clock3 size={17} /></span><strong>Temporary drop</strong><span className="coming-soon">COMING SOON</span></div>
                    <p>Share a file for a limited time. You choose when it expires.</p>
                    <button className="subtle-button" onClick={() => setActive("temporary")}>Explore temporary files <ArrowUpRight size={15} /></button>
                  </div>
                  <div className="privacy-note"><ShieldCheck size={17} /><span><strong>Privacy by design</strong><small>Your files will remain private. Sharing is always explicit and revocable.</small></span></div>
                </div>
              </section>
            </>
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

          <footer className="footer"><span>© 2026 TholsVault</span><span><LockKeyhole size={13} /> Private by default</span><span>Built for your peace of mind</span></footer>
        </div>
      </main>
    </div>
  );
}

export default App;
