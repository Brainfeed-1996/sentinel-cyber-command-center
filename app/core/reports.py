from fpdf import FPDF
from datetime import datetime

class SentinelReport(FPDF):
    def header(self):
        # En-tête style Technologique
        self.set_fill_color(0, 40, 0) # Vert très foncé
        self.rect(0, 0, 210, 30, 'F')
        self.set_font('Courier', 'B', 16)
        self.set_text_color(0, 255, 0) # Vert néon
        self.cell(0, 10, 'SENTINEL-CYBER-COMMAND-CENTER REPORT', 0, 1, 'C')
        self.set_font('Courier', '', 10)
        self.cell(0, 5, f'GENERE LE : {datetime.now().strftime("%d/%m/%Y %H:%M")}', 0, 1, 'C')
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font('Courier', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Confidentiel - sentinel-cyber-command-center - Page {self.page_no()}', 0, 0, 'C')

def generate_scan_pdf(scan_data):
    pdf = SentinelReport()
    pdf.add_page()
    pdf.set_font('Courier', '', 12)
    pdf.set_text_color(0, 0, 0)

    # Section Cible
    pdf.set_font('Courier', 'B', 14)
    pdf.cell(0, 10, f"CIBLE ANALYSEE : {scan_data['target']}", 1, 1, 'L')
    pdf.ln(5)

    # Section Ports
    pdf.set_font('Courier', 'B', 12)
    pdf.cell(0, 10, "1. INFRASTRUCTURE DETECTEE", 0, 1)
    pdf.set_font('Courier', '', 11)
    pdf.multi_cell(0, 10, f"Ports identifiés : {scan_data['ports']}")
    pdf.ln(5)

    # Section IA
    pdf.set_font('Courier', 'B', 12)
    pdf.cell(0, 10, "2. ANALYSE STRATEGIQUE (GEMINI IA)", 0, 1)
    pdf.set_font('Courier', '', 10)
    # Remplacement des caractères spéciaux pour éviter les erreurs PDF
    analysis_text = scan_data['analysis'].replace('’', "'").replace('•', '-')
    pdf.multi_cell(0, 7, analysis_text)

    filename = f"report_{scan_data['id']}.pdf"
    pdf.output(filename)
    return filename
