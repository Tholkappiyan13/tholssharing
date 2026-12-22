import { useEffect, useRef, useState } from "react";
import { getDocument, GlobalWorkerOptions } from "pdfjs-dist";
import workerSrc from "pdfjs-dist/build/pdf.worker.min.mjs?url";

GlobalWorkerOptions.workerSrc = workerSrc;

export default function PdfPreview({ data, fileName }: { data: ArrayBuffer; fileName: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [pageCount, setPageCount] = useState(0);
  const [pageNumber, setPageNumber] = useState(1);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    let renderTask: { cancel: () => void; promise: Promise<void> } | undefined;
    let loadingTask: ReturnType<typeof getDocument> | undefined;
    async function render() {
      setLoading(true);
      setError("");
      try {
        loadingTask = getDocument({ data: new Uint8Array(data.slice(0)) });
        const pdf = await loadingTask.promise;
        if (cancelled) { await pdf.destroy(); return; }
        setPageCount(pdf.numPages);
        const page = await pdf.getPage(pageNumber);
        if (cancelled || !canvasRef.current || !containerRef.current) return;
        const base = page.getViewport({ scale: 1 });
        const width = Math.max(240, containerRef.current.clientWidth - 28);
        const viewport = page.getViewport({ scale: Math.min(2, width / base.width) });
        const canvas = canvasRef.current;
        const ratio = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.floor(viewport.width * ratio);
        canvas.height = Math.floor(viewport.height * ratio);
        canvas.style.width = Math.floor(viewport.width) + "px";
        canvas.style.height = Math.floor(viewport.height) + "px";
        const context = canvas.getContext("2d");
        if (!context) throw new Error("Your browser cannot display this PDF.");
        context.setTransform(ratio, 0, 0, ratio, 0, 0);
        renderTask = page.render({ canvasContext: context, viewport });
        await renderTask.promise;
      } catch (cause) {
        if (!cancelled) setError(cause instanceof Error ? cause.message : "This PDF could not be displayed.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void render();
    return () => {
      cancelled = true;
      renderTask?.cancel();
      void loadingTask?.destroy();
    };
  }, [data, pageNumber]);

  return <div className="pdf-preview" ref={containerRef}>
    <div className="pdf-preview-toolbar">
      <span>{fileName}</span>
      <div><button type="button" disabled={pageNumber <= 1 || loading} onClick={() => setPageNumber(value => value - 1)}>Previous</button><strong>{pageCount ? pageNumber + " / " + pageCount : "—"}</strong><button type="button" disabled={!pageCount || pageNumber >= pageCount || loading} onClick={() => setPageNumber(value => value + 1)}>Next</button></div>
    </div>
    {loading && <p className="pdf-preview-state">Rendering page…</p>}
    {error && <p className="pdf-preview-error" role="alert">{error}</p>}
    <canvas ref={canvasRef} aria-label={"Page " + pageNumber + " of " + fileName}/>
  </div>;
}
