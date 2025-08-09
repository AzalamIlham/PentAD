import cmd
import datetime
from tabulate import tabulate
from impacket.smbconnection import SMBConnection
import io 
import tempfile
import os
import subprocess
import re
import base64
import argparse
from pentad_search import SMBSearcher
from scan_pentad import SMBScanner
from pdf_report import PentadPDFReport
import matplotlib.pyplot as plt

class SMBInteractiveShell(cmd.Cmd):
    intro = "Bienvenue dans PentAD Shell. Tapez help ou ? pour la liste des commandes.\n"    
    #-----------------------------------------------------------------------------------------------------------------------
    def __init__(self, dc_ip, username, password):
        super().__init__()
        self.dc_ip = dc_ip
        self.username = username
        self.connected = False 
        self.password = password
        self.smb = None
        self.current_share = None
        self.current_path = "\\"
        self.connect()

     #----------------------------------------------------------------------------------------------------------------------
    @property
    def prompt(self):
        share = self.current_share if self.current_share else ""
        path = self.current_path if self.current_path else "\\"
        return f"(PentAD-shell) {share}:{path}> "
        
    #-----------------------------------------------------------------------------------------------------------------------
    def connect(self):
        try:
            self.smb = SMBConnection(self.dc_ip, self.dc_ip)
            self.smb.login(self.username, self.password)
            self.connected = True  
            print(f"[+] Connecté à {self.dc_ip} en tant que {self.username}")
        except Exception as e:
            print(f"Erreur de connexion SMB: {e}")
            self.smb = None
            self.connected = False
    #-----------------------------------------------------------------------------------------------------------------------
    def do_listshares(self, arg):
        if not self.smb:
            print("Pas de connexion SMB.")
            return

        SHARE_TYPES = {
            0: "Disque",
            1: "Imprimante",
            2: "Appareil",
            3: "IPC",
            2147483648: "Administratif",
            2147483651: "IPC Admin"
        }

        try:
            shares = self.smb.listShares()
            table = []

            for share in shares:
                name = share['shi1_netname'].rstrip('\x00')
                type_raw = share['shi1_type']
                comment = share['shi1_remark'].rstrip('\x00') if share['shi1_remark'] else ""

                share_type = SHARE_TYPES.get(type_raw, f"Inconnu ({type_raw})")
                table.append([name, share_type, comment])

            print(tabulate(table, headers=["Nom", "Type", "Description"], tablefmt="fancy_grid"))

        except Exception as e:
            print(f"Erreur lors de la récupération des shares: {e}")
    #------------------------------------------------------------------------------------------------------------------------
    def do_use(self, share):
        if not share:
            print("Usage: use <share>")
            return
        self.current_share = share
        self.current_path = "\\"
        print(f"[+] Partage {share} sélectionné.")
    #----------------------------------------------------------------------------------------------------------------------
    def do_ls(self, arg):
        if not self.current_share:
            print("Aucun partage sélectionné. Utilisez 'use <share>'")
            return
        try:
            path = self.current_path if self.current_path else '\\'
            files = self.smb.listPath(self.current_share, path + '\\*')
            table = []
            for f in files:
                name = f.get_longname()
                if name in ['.', '..']:
                    continue
                filetype = "DIR" if f.is_directory() else "FILE"
                size = f.get_filesize()
                mtime = datetime.datetime.fromtimestamp(f.get_mtime_epoch()).strftime('%Y-%m-%d %H:%M:%S')
                attrs = f.get_attributes()
                perms = hex(attrs)
                table.append([filetype, perms, size, mtime, name])
            print(tabulate(table, headers=["Type", "Attrs", "Size", "Modif", "Name"], tablefmt="fancy_grid"))
        except Exception as e:
            print(f"Erreur lors de la liste des fichiers: {e}")
    #---------------------------------------------------------------------------------------------------------------------
    def do_cd(self, directory):
        if not self.current_share:
            print("Aucun partage sélectionné. Utilisez 'use <share>'")
            return
        if not directory:
            print("Usage: cd <répertoire>")
            return

        if directory == "..":
            if self.current_path and self.current_path != "\\":
                parts = self.current_path.rstrip("\\").split("\\")
                self.current_path = "\\" + "\\".join(parts[:-1]) if len(parts) > 1 else "\\"
            return

        if directory.startswith("\\"):
            new_path = directory
        else:
            if self.current_path == "\\":
                new_path = "\\" + directory
            else:
                new_path = self.current_path.rstrip("\\") + "\\" + directory

        try:
            self.smb.listPath(self.current_share, new_path + "\\*")
            self.current_path = new_path
        except Exception as e:
            print(f"Répertoire introuvable ou erreur: {e}")
    #---------------------------------------------------------------------------------------------------------------------
    def do_pwd(self, arg):
        if not self.current_share:
            print("Aucun partage sélectionné.")
        else:
            print(f"\\\\{self.dc_ip}\\{self.current_share}{self.current_path}")
    #----------------------------------------------------------------------------------------------------------------------
    def normalize_path(self, path):
        p = path.lstrip("\\").replace("\\\\", "\\")
        return p
   #-----------------------------------------------------------------------------------------------------------------------
    def do_cat(self, filename):
        if not self.current_share:
            print("Aucun partage sélectionné. Utilisez 'use <share>'")
            return
        if not filename:
            print("Usage: cat <fichier>")
            return
        try:
            filename = filename.strip().strip('"').strip("'")
            path = self.current_path.strip("\\")
            relative_path = f"{path}\\{filename}" if path else filename

            print(f"[DEBUG] Lecture de fichier via getFile: '{relative_path}'")

            with tempfile.NamedTemporaryFile(delete=False, mode="wb", suffix=".txt") as tmp_file:
                self.smb.getFile(self.current_share, relative_path, tmp_file.write)
                tmp_path = tmp_file.name
            subprocess.call(["nano", tmp_path]) 
            os.remove(tmp_path)
        except Exception as e:
            print(f"[✗] Erreur lecture fichier via éditeur: {e}")
        
    #-----------------------------------------------------------------------------------------------------------------------
    def do_get(self, filename):
        if not self.current_share:
            print("Aucun partage sélectionné. Utilisez 'use <share>'")
            return
        if not filename:
            print("Usage: get <fichier>")
            return

        try:
            filename = filename.strip().strip('"').strip("'")
            path = self.current_path.strip("\\")
            relative_path = f"{path}\\{filename}" if path else filename

            print(f"[+] Téléchargement du fichier : '{relative_path}'")

            with open(filename, "wb") as local_file:
                self.smb.getFile(self.current_share, relative_path, local_file.write)

            print(f"[✓] Téléchargement terminé : {filename}")

        except Exception as e:
            print(f"[✗] Erreur téléchargement fichier : {e}")
    #-----------------------------------------------------------------------------------------------------------------------
    def do_exit(self, arg):
        print("Déconnexion et sortie.")
        if self.smb:
            self.smb.logoff()
        return True
    #------------------------------------------------------------------------------------------------------------------------
    def do_search(self, arg):
        if not self.current_share:
            print("Aucun partage sélectionné. Utilisez 'use <share>'")
            return

        parser = argparse.ArgumentParser()
        parser.add_argument('--name', help='Recherche par nom (regex)')
        parser.add_argument('--content', help='Recherche par contenu')
        parser.add_argument('--ext', help='Extensions à inclure (séparées par des virgules)')
        
        try:
            args = parser.parse_args(arg.split())
        except:
            print("Usage: search --name=<regex> OU search --content=<mot-clé> [--ext=txt,xml]")
            return

        searcher = SMBSearcher(self.smb)
        path = self.current_path if self.current_path else "\\"

        extensions = None
        if args.ext:
            extensions = [f".{ext.strip()}" for ext in args.ext.split(',')]

        if args.name:
            print(f"[+] Recherche de fichiers avec le motif: {args.name}")
            results = searcher.search_by_name(self.current_share, path, args.name)
        elif args.content:
            print(f"[+] Recherche de fichiers contenant: {args.content}")
            results = searcher.search_by_content(
                self.current_share, 
                path, 
                args.content,
                extensions=extensions
            )
        else:
            print("Usage: search --name=<regex> OU search --content=<mot-clé> [--ext=txt,xml]")
            return

        if results:
            print("\nRésultats de la recherche:")
            for result in results:
                print(f" - {result}")
        else:
            print("Aucun résultat trouvé.")
#-----------------------------------------------------------------------------------------------------------------------------
    def do_scan(self, arg):
        parser = argparse.ArgumentParser()
        parser.add_argument('--dir', help='Chemin à scanner. Ex: --dir=//share/path')
        try:
            args = parser.parse_args(arg.split())
        except:
            print("Usage: scan [--dir=//share/path]")
            return

        report = PentadPDFReport()  # Initialisation ici

        # CAS 1 : scan --dir=//share/path
        if args.dir:
            dir_path = args.dir.strip()
            if not dir_path.startswith("//"):
                print("Chemin invalide. Utilisez le format : --dir=//share/path")
                return

            parts = dir_path[2:].split("/", 1)
            if not parts or len(parts) < 1:
                print("Chemin invalide. Utilisez le format : --dir=//share/path")
                return

            share_name = parts[0]
            sub_path = "/" + parts[1] if len(parts) > 1 else "\\"

            print(f"[+] Scan du partage '{share_name}' dans le répertoire : {sub_path}")

            scanner = SMBScanner(self.smb)
            try:
                results = scanner.scan_directory(share_name, sub_path)
            except Exception as e:
                print(f"[✗] Erreur lors du scan : {e}")
                return
            if results:
                cleaned_results = []
                for file_data in results:
                    if not isinstance(file_data, dict):
                        continue

                    cleaned_data = {
                        "severity": file_data.get("severity", "🟢 FAIBLE"),
                        "keyword": file_data.get("keyword", "N/A"),
                        "content": file_data.get("content", ""),
                        "path": file_data.get("path", ""),
                        "size": file_data.get("size", 0),
                        "share": share_name
                    }

                    cleaned_results.append(cleaned_data)

                report.generate_pdf_report(cleaned_results, share_name=share_name)

          
            else:
                print(f"[!] Aucun fichier sensible trouvé sur {share_name}, aucun rapport généré.")

            return

        # CAS 2 : scan (tous les partages)
        if not self.smb:
            print("Pas de connexion SMB.")
            return

        print("[+] Début du scan de tous les partages SMB...\n")

        try:
            shares = self.smb.listShares()
        except Exception as e:
            print(f"[✗] Impossible de lister les shares: {e}")
            return

        scanner = SMBScanner(self.smb)
        sensitive_results = []

        for share in shares:
            share_name = share['shi1_netname'].rstrip('\x00')
            print(f"[+] Scan du partage: {share_name}")

            try:
                results = scanner.scan_directory(share_name, "\\")

                for file_data in results:
                    if not isinstance(file_data, dict):
                        continue

                    cleaned_data = {
                        "severity": file_data.get("severity", "🟢 FAIBLE"),
                        "keyword": file_data.get("keyword", "N/A"),
                        "content": file_data.get("content", ""),
                        "path": file_data.get("path", ""),
                        "size": file_data.get("size", 0),
                        "share": share_name
                    }

                    sensitive_results.append(cleaned_data)

                print(f"[✓] Terminé pour {share_name} ({len(results)} fichiers analysés)")

            except Exception as e:
                print(f"[✗] Erreur sur le partage {share_name}: {e}")
                continue  

        if sensitive_results:
            print("\n[+] Génération du rapport PDF global...")
            report.generate_pdf_report(sensitive_results, share_name="TOUS_LES_PARTAGES")
        else:
            print("\n[!] Aucun fichier sensible trouvé, aucun rapport généré.")

    #------------------------------------------------------------------------------------------------------------------------
    def do_quit(self, arg):
        return self.do_exit(arg)
 
    #------------------------------------------------------------------------------------------------------------------------
    def do_help(self, arg):
        commands = [
        ["help", "Affiche ce résumé d’aide"],
        ["listshares", "Liste les partages SMB disponibles"],
        ["use <share>", "Sélectionne un partage à explorer"],
        ["ls", "Liste les fichiers/répertoires du répertoire courant"],
        ["cd <dir>", "Change de répertoire dans le partage"],
        ["pwd", "Affiche le chemin actuel dans le partage"],
        ["cat <file>", "Affiche le contenu d’un fichier"],
        ["get <file>", "Télécharge un fichier localement"],
        ["search --name=<regex>", "Recherche de fichiers par nom avec regex"],
        ["search --content=<mot>", "Recherche de fichiers contenant un mot-clé"],
        ["scan [--dir=CHEMIN]", "Analyse les fichiers sensibles sur SMB "],
        ["exit / quit", "Ferme proprement la session"]
    ]
        print(tabulate(commands, headers=["Commande", "Description"], tablefmt="fancy_grid"))
    #----------------------------------------------------------------------------------Fin----------------------------
