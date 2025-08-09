import os
from datetime import datetime
from fpdf import FPDF
import matplotlib.pyplot as plt
from textwrap import shorten
from collections import defaultdict

#-----------------------------------------------------------------------------------------------------------------------------
class PentadPDFReport:
    def __init__(self, logo_path=None):
        self.logo_path = "logo.png"  
        
#-----------------------------------------------------------------------------------------------------------------------------
    def generate_pdf_report(self, results, share_name, output_file=None):
        output_dir = "output"
        os.makedirs(output_dir, exist_ok=True)

        severity_mapping = {
            "🔴 CRITIQUE": "[CRITIQUE]",
            "🟠 HAUTE": "[HAUTE]",
            "🟡 MOYENNE": "[MOYENNE]",
            "🟢 FAIBLE": "[FAIBLE]"
        }

        safe_results = []
        seen_paths = set()
        share_names = set()  # Je suppose que tu avais oublié cette déclaration

        for r in results:
            if r is None:
                continue

            path = r.get("path", "")
            keyword = r.get("keyword", "")
            unique_key = (path, keyword)  # Unicité basée sur path + keyword

            if unique_key in seen_paths:
                continue  # Fichier déjà ajouté

            seen_paths.add(unique_key)

            safe_r = r.copy()
            safe_r["severity"] = severity_mapping.get(r.get("severity", "🟢 FAIBLE"), r.get("severity", "🟢 FAIBLE"))
            safe_r["keyword"] = r.get("keyword", "N/A")
            safe_r["path"] = r.get("path", "")
            safe_r["size"] = r.get("size", 0)
            content = r.get("content") or ""
            safe_r["content"] = str(content).replace('\n', ' ').strip()

            safe_results.append(safe_r)

        # Maintenant que safe_results est complet, on crée stats
        stats = {
            "total_files": len(safe_results),
            "by_severity": {},
            "by_extension": {},
            "by_share": {},
            "sensitive_types": {}
        }

        # Remplir stats à partir de safe_results
        for r in safe_results:
            sev = r["severity"]
            stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1

            ext = os.path.splitext(r["path"])[1].lower() or "no_ext"
            stats["by_extension"][ext] = stats["by_extension"].get(ext, 0) + 1

            share = r["path"].split("\\")[0] if "\\" in r["path"] else "root"
            stats["by_share"][share] = stats["by_share"].get(share, 0) + 1
            share_names.add(share)

            kw = r["keyword"]
            stats["sensitive_types"][kw] = stats["sensitive_types"].get(kw, 0) + 1

        # Suite du code pour gérer output_file, pdf, etc.
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            clean_share_name = share_name.strip().split()[-1] if share_name else "unknown"
            output_file = f"smb_report_{clean_share_name}_{timestamp}.pdf"
        output_path = os.path.join(output_dir, output_file)

        # Création du PDF (pas changé ici)
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)

        self._build_cover_page(pdf, share_name)

        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, 'Rapport d\'audit SMB - Pentest', 0, 1, 'C')
        pdf.ln(10)

        pdf.set_font("Helvetica", "", 12)
        pdf.cell(0, 10, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
        pdf.cell(0, 10, f"Partage scanné: {share_name}", 0, 1)
        pdf.cell(0, 10, f"Total fichiers analysés: {stats['total_files']}", 0, 1)
        pdf.ln(10)

        risk_score = self._calculate_risk_score(stats)
        pdf.set_fill_color(200, 220, 255)
        pdf.cell(0, 10, f"SCORE DE RISQUE: {risk_score}/100", 0, 1, 'C', True)
        pdf.ln(15)



        self._add_shares_list_page(pdf, share_names)
        self._add_global_stats_page(pdf, stats)
        self._add_technical_details_page(pdf, safe_results)


        try:
            pdf.output(output_path)
            print(f"✅ Rapport généré avec succès: {output_path}")
            return True
        except Exception as e:
            print(f"❌ Erreur lors de la génération du PDF: {str(e)}")
            return False

#---------------------------------------------------------------------------------------------------------------------------

    def _add_shares_list_page(self, pdf, shares):
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 12, "Liste des Partages Identifiés", 0, 1, "C")
        pdf.ln(10)

        pdf.set_font("Helvetica", "", 12)
        if not shares:
            pdf.cell(0, 10, "Aucun partage identifié.", 0, 1)
        else:
            for i, share in enumerate(sorted(shares), 1):
                pdf.cell(10, 10, f"{i}.", 0, 0)
                pdf.cell(0, 10, share, 0, 1)
                
      
#---------------------------------------------------------------------------------------------------------------------------
    def _build_cover_page(self, pdf, share_name):
        pdf.add_page()

        # Titre principal
        pdf.set_font("Helvetica", "B", 24)
        pdf.set_text_color(0, 51, 102)  # bleu foncé pro
        pdf.cell(0, 20, "Rapport d'Audit SMB - Pentest", 0, 1, "C")
        pdf.ln(5)

        # Insertion du logo centré
        logo_path = "logo.png"
        if os.path.exists(logo_path):
            try:
                page_width = pdf.w - 2 * pdf.l_margin
                logo_width = 90
                x_logo = (page_width - logo_width) / 2 + pdf.l_margin
                pdf.image(logo_path, x=x_logo, w=logo_width)
                pdf.ln(15)
            except Exception as e:
                print(f"⚠️ Impossible d’insérer le logo : {e}")

        # Date en haut à droite
        pdf.set_font("Helvetica", "I", 10)
        date_str = datetime.now().strftime("%d %B %Y à %H:%M")
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 10, f"Date : {date_str}", 0, 1, "R")
        pdf.ln(10)

        # Description professionnelle avec cadre
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "", 12)
        description = (
            "PentAD est un outil spécialisé d’énumération Active Directory via le protocole SMB. "
            "Il automatise la collecte et l’analyse des ressources partagées, "
            "l’extraction sécurisée des mots de passe Group Policy Preferences (GPP), "
            "ainsi que la recherche approfondie de fichiers sensibles, "
            "dans le but d’identifier les vulnérabilités et renforcer la sécurité des infrastructures réseau."
        )
        description = description.replace("’", "'")  # <-- Remplacement ici
        # Dessiner un cadre autour du texte
        x_start = pdf.get_x()
        y_start = pdf.get_y()
        width = pdf.w - 2 * pdf.l_margin
        # Hauteur estimée après multi_cell
        pdf.multi_cell(width, 7, description, align="J")
        y_end = pdf.get_y()
        height = y_end - y_start
        pdf.rect(x_start, y_start, width, height)

        pdf.ln(10)
#--------------------------------------------------------------------------------------------------------------------------       
    def _calculate_risk_score(self, stats):
        weights = {
            "[CRITIQUE]": 10,
            "[HAUTE]": 5,
            "[MOYENNE]": 2,
            "[FAIBLE]": 1
        }
        score = 0
        for sev, count in stats["by_severity"].items():
            score += weights.get(sev, 1) * count
        return min(100, score)
#-----------------------------------------------------------------------------------------------------------------------------
    def _generate_stats_charts(self, stats):
        os.makedirs("output/charts", exist_ok=True)
        plt.figure(figsize=(6, 4))
        severities = list(stats["by_severity"].keys())
        counts = list(stats["by_severity"].values())
        colors = {"[CRITIQUE]": "red", "[HAUTE]": "orange", "[MOYENNE]": "gold", "[FAIBLE]": "green"}
        bar_colors = [colors.get(sev, "grey") for sev in severities]
        plt.bar(severities, counts, color=bar_colors)
        plt.title("Répartition par Sévérité")
        plt.xlabel("Niveau de Sévérité")
        plt.ylabel("Nombre de fichiers")
        plt.tight_layout()
        chart_path = "output/charts/severity_chart.png"
        plt.savefig(chart_path)
        plt.close()
        return chart_path
#------------------------------------------------------------------------------------------------------------------------------

    def _severity_value(self, severity):
        """
        Attribue une valeur numérique à chaque niveau de sévérité pour permettre la comparaison.
        Plus la valeur est élevée, plus la sévérité est critique.
        """
        severity_order = {
            "Low": 1,
            "Medium": 2,
            "High": 3,
            "Critical": 4
        }
        return severity_order.get(severity, 0)  
        
#------------------------------------------------------------------------------------------------------------------------------
    def _add_technical_details_page(self, pdf, results):
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 12, "Détails Techniques", 0, 1, "C")
        pdf.ln(10)

        # En-tête du tableau
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(25, 8, "Sévérité", 1, 0, "C")
        pdf.cell(30, 8, "Mot-clé(s)", 1, 0, "C")
        pdf.cell(110, 8, "Chemin fichier", 1, 0, "C")
        pdf.cell(25, 8, "Taille", 1, 1, "C")

        pdf.set_font("Helvetica", "", 10)

        # Grouper par fichier
        grouped = defaultdict(lambda: {"severity": None, "keywords": set(), "size": 0})
        for r in results:
            path = r["path"]
            severity = r["severity"]
            keyword = r["keyword"]
            size = r["size"]

            if grouped[path]["severity"] is None:
                grouped[path]["severity"] = severity
            else:
                # Garder la sévérité la plus critique
                if self._severity_value(severity) > self._severity_value(grouped[path]["severity"]):
                    grouped[path]["severity"] = severity

            grouped[path]["keywords"].add(keyword)
            grouped[path]["size"] = size  # suppose que la taille est la même à chaque fois

        # Affichage par fichier
        for path, data in grouped.items():
            keywords = ", ".join(sorted(data["keywords"]))

            # Gestion du saut de page
            if pdf.get_y() > 260:
                pdf.add_page()
                pdf.set_font("Helvetica", "B", 12)
                pdf.cell(25, 8, "Sévérité", 1, 0, "C")
                pdf.cell(30, 8, "Mot-clé(s)", 1, 0, "C")
                pdf.cell(110, 8, "Chemin fichier", 1, 0, "C")
                pdf.cell(25, 8, "Taille", 1, 1, "C")
                pdf.set_font("Helvetica", "", 10)

            # Calcul des lignes nécessaires pour keywords et path
            keyword_lines = pdf.multi_cell(30, 4.5, keywords, 0, split_only=True)
            path_lines = pdf.multi_cell(110, 4.5, path, 0, split_only=True)
            cell_height = max(len(keyword_lines), len(path_lines)) * 4.5

            # Écriture de la ligne avec retour à la ligne dans Mot-clé(s) et Chemin fichier
            x_start = pdf.get_x()
            y_start = pdf.get_y()

            pdf.cell(25, cell_height, data["severity"], 1, 0, "C")

            # Mot-clé(s)
            x_keywords = pdf.get_x()
            y_keywords = pdf.get_y()
            pdf.multi_cell(30, 4.5, keywords, 1)
            pdf.set_xy(x_keywords + 30, y_keywords)

            # Chemin fichier
            x_path = pdf.get_x()
            y_path = pdf.get_y()
            pdf.multi_cell(110, 4.5, path, 1)
            pdf.set_xy(x_path + 110, y_path)

            # Taille
            pdf.cell(25, cell_height, str(data["size"]), 1, 1, "C")
            
            
    def _add_global_stats_page(self, pdf, stats):
        # Génère le graphique et récupère le chemin de l'image
        chart_path = self._generate_stats_charts(stats)

        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, "Statistiques Globales", 0, 1, "C")
        pdf.ln(10)

        # Insertion du graphique
        # Ajuste x, y, w, h pour bien placer ton image dans la page
        pdf.image(chart_path, x=30, y=40, w=150)

        pdf.ln(85)  # pour espacer un peu en dessous si tu veux ajouter du texte

        pdf.set_font("Helvetica", "", 12)
        pdf.cell(0, 10, "Répartition des fichiers par niveau de sévérité.", 0, 1, "C")


#------------------------------------------------------------------------------------------------------------------------------
if __name__ == "__main__":
    fake_results = [
        {
            "severity": "🔴 CRITIQUE",
            "keyword": "Password",
            "content": "Mot de passe trouvé dans fichier config",
            "path": "share1\\folder\\file1.txt",
            "size": 1234,
        },
        {
            "severity": "🟠 HAUTE",
            "keyword": "API_KEY",
            "content": "Clé API exposée",
            "path": "share1\\folder\\file2.txt",
            "size": 5678,
        },
        {
            "severity": "🟡 MOYENNE",
            "keyword": "Token",
            "content": "Token JWT en clair",
            "path": "share2\\file3.txt",
            "size": 4321,
        },
    ]

    generator = PentadPDFReport()
