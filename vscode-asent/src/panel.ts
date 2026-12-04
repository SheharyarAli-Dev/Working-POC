// The one ASENT report panel (a webview). It shows HTML from html.ts and nothing else: no scripts,
// no command links, no local files, no messages to or from the page.
import * as vscode from "vscode";
import * as crypto from "crypto";
import { renderPanel } from "./html";
import { GateReport } from "./report";
import { PersistedDashboard } from "./backend";

export class ReportPanel {
  private panel: vscode.WebviewPanel | undefined;
  private html: string | undefined;
  private backend: PersistedDashboard | undefined;

  show(report: GateReport | null, message?: string): void {
    if (!this.panel) {
      this.panel = vscode.window.createWebviewPanel("asent.report", "ASENT report", vscode.ViewColumn.Active, {
        enableScripts: false,
        enableCommandUris: false,
        enableForms: false,
        localResourceRoots: [],
      });
      this.panel.onDidDispose(() => { this.panel = undefined; this.html = undefined; this.backend = undefined; });
    } else {
      this.panel.reveal(undefined, true);
    }
    this.render(report, message, this.backend);
  }

  /** Re-render if the panel is open (a new report arrived); never opens it. */
  refresh(report: GateReport | null, message?: string): void {
    if (this.panel) this.render(report, message, this.backend);
  }

  /** Attach persisted API data to the existing report view; this never opens a hidden panel. */
  setBackend(report: GateReport | null, backend: PersistedDashboard): void {
    this.backend = backend;
    if (this.panel) this.render(report, undefined, backend);
  }

  get isVisible(): boolean { return this.panel?.visible === true; }

  get visibleHtml(): string | undefined {
    return this.html;
  }

  dispose(): void {
    this.panel?.dispose();
  }

  private render(report: GateReport | null, message?: string, backend?: PersistedDashboard): void {
    const nonce = crypto.randomBytes(16).toString("base64");
    this.html = renderPanel(report, { nonce, message }, backend);
    this.panel!.webview.html = this.html;
  }
}
