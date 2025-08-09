import re
import os
import tempfile
from impacket.smbconnection import SMBConnection
import base64
from cryptography.fernet import Fernet
import hashlib
import json
from datetime import datetime
from fpdf import FPDF
import matplotlib.pyplot as plt

class SMBScanner:
#-----------------------------------------------------------------------------------------------------------------------
    def __init__(self, smb_connection, keywords_file="keywords.txt", file_patterns_file="file_patterns.txt", cache_file="smbscan_cache.json",whitelist_file="whitelist.txt"):
    
        self.smb = smb_connection
        self.keywords_file = keywords_file
        self.file_patterns_file = file_patterns_file
        self.cache_file = cache_file
        self.whitelist_file = whitelist_file
        self.whitelist=self.load_whitelist()
        self.sensitive_keywords = self._load_keywords()
        self.file_patterns = self._load_file_patterns()
        self.category_severity = {
            "SECURITY": "🔴 CRITIQUE",
            "CONFIG": "🟠 HAUTE",
            "DOCUMENTS": "🟡 MOYENNE",
            "PERSONAL": "🟡 MOYENNE",
            "NETWORK": "🟢 FAIBLE"
        }
        self.crypto_key = Fernet.generate_key()
        self.cipher = Fernet(self.crypto_key)
        self.cache = self._load_cache()
        self.current_scan_hash = None

#----------------------------------------------------------------------------------------------------------------------------
    def _load_keywords(self):
        keywords = []
        current_category = None
        try:
            if os.path.exists(self.keywords_file):
                with open(self.keywords_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        if line.startswith('[') and line.endswith(']'):
                            current_category = line.strip('[]').upper()
                            continue
                        if line.startswith("r'") and line.endswith("'"):
                            pattern_str = line[2:-1]
                        elif line.startswith('r"') and line.endswith('"'):
                            pattern_str = line[2:-1]
                        else:
                            pattern_str = line
                        try:
                            pattern = re.compile(pattern_str, re.IGNORECASE)
                            keywords.append((pattern, current_category))
                        except re.error as e:
                            print(f"⚠️ Regex invalide ignorée : {pattern_str} - {e}")
                return keywords
            else:
                return []
        except Exception as e:
            print(f"⚠️ Erreur de chargement des mots-clés regex: {e}")
            return []

#----------------------------------------------------------------------------------------------------------------------            
    def load_whitelist(self):
        try:
            with open(self.whitelist_file, "r", encoding="utf-8") as f:
                whitelist = [line.strip().rstrip('\\') for line in f if line.strip()]
                return whitelist
        except FileNotFoundError:
            print("⚠️ Fichier whitelist.txt introuvable, aucune exclusion")
            return []
#------------------------------------------------------------------------------------------------------------------------------


    def is_whitelisted(self, path):
        """Vérifie si un chemin est dans la whitelist en gérant correctement les wildcards et normalisations"""
        normalized_path = os.path.normpath(path).lower().replace('/', '\\')
        
        for w in self.whitelist:
            wl = os.path.normpath(w).lower().replace('/', '\\').rstrip('\\')
            if '*' in wl:
                wl_regex = re.escape(wl).replace('\\*', '.*') + '$'
                if re.match(wl_regex, normalized_path):
                    return True
            else:
                if (normalized_path == wl or 
                    normalized_path.startswith(wl + '\\')):
                    return True
        return False
#-----------------------------------------------------------------------------------------------------------------------------
    def _load_file_patterns(self):
        """Charge les motifs de fichiers à scanner"""
        try:
            if os.path.exists(self.file_patterns_file):
                with open(self.file_patterns_file, 'r') as f:
                    return [line.strip().lower() for line in f if line.strip()]
            return ['.txt', '.conf', '.ini', '.xml', '.json', '.env', '.cfg']
        except Exception as e:
            print(f"⚠️ Erreur de chargement des motifs de fichiers: {e}")
            return ['.txt', '.conf', '.ini', '.xml']
#------------------------------------------------------------------------------------------------------------------------------
    def _get_default_keywords(self):
        """Retourne les mots-clés par défaut"""
        return []
#------------------------------------------------------------------------------------------------------------------------------
    def _generate_path_hash(self, share, path):
        """Génère un hash unique pour un chemin donné"""
        path_str = f"{share}:{path}".lower().encode('utf-8')
        return hashlib.md5(path_str).hexdigest()
#------------------------------------------------------------------------------------------------------------------------------
    def _load_cache(self):
        """Charge le cache depuis le fichier"""
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
        except Exception as e:
            print(f"⚠️ Erreur de chargement du cache: {e}")
        return {}
#------------------------------------------------------------------------------------------------------------------------------
    def _save_cache(self):
        """Sauvegarde le cache dans le fichier"""
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
        except Exception as e:
            print(f"⚠️ Erreur de sauvegarde du cache: {e}")
            
#------------------------------------------------------------------------------------------------------------------------------
    def clear_cache(self):
        """Vide complètement le cache"""
        self.cache = {}
        try:
            if os.path.exists(self.cache_file):
                os.remove(self.cache_file)
            print("✅ Cache vidé avec succès")
        except Exception as e:
            print(f"⚠️ Erreur lors de la suppression du cache: {e}")
#-----------------------------------------------------------------------------------------------------------------------------
    def _is_encrypted(self, text):
        """Détecte si le texte est potentiellement chiffré"""
        patterns = [
            r'^[A-Za-z0-9+/=]{32,}$',  
            r'^[A-Fa-f0-9]{32,}$',    
            r'^gAAAA[A-Za-z0-9+/=]+$' 
        ]
        return any(re.match(p, text) for p in patterns)
        
#------------------------------------------------------------------------------------------------------------------------------
    def _try_decrypt(self, text):
        """Déchiffre spécifiquement les cpassword Active Directory"""
        try:
            if text.startswith("AES") or len(text) in [52, 108]:
                return "🔒 (cpassword AD - Utilisez 'gpp-decrypt' pour déchiffrer)"
            
            if len(text) in [44, 88]: 
                from Crypto.Cipher import AES
                from Crypto.Protocol.KDF import PBKDF2
                try:
                    key = b"\x4e\x99\x06\xe8\xfc\xb6\x6c\xc9\xfa\xf4\x93\x10\x62\x0f\xfe\xe8\xf4\x96\xe8\x06\xcc\x05\x79\x90\x20\x9b\x09\xa4\x33\xb6\x6c\x1b"
                    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00'*16)
                    decrypted = cipher.decrypt(base64.b64decode(text))
                    return f"🔓 (Déchiffré: {decrypted.decode('utf-16-le').strip('\x00')})"
                except:
                    return "🔒 (cpassword AD - Déchiffrement échoué)"
            decoded = base64.b64decode(text).decode('utf-8')
            if len(decoded) > 3:
                return f"🔓 (Déchiffré: {decoded})"
        except:
            pass
        
        return "🔒 (Chiffré)"
#------------------------------------------------------------------------------------------------------------------------------
    def _get_severity(self, category):
        return self.category_severity.get(category.upper(), "🟢 FAIBLE")
    
#-----------------------------------------------------------------------------------------------------------------------------
    def scan_directory(self, share, path, use_cache=True):
        results = []
        try:
            path_hash = self._generate_path_hash(share, path)
            if use_cache and path_hash in self.cache:
                print(f"ℹ️ Utilisation du cache pour {path}")
                return self.cache[path_hash]
            
            search_path = path.rstrip('\\') + '\\*'
            files = self.smb.listPath(share, search_path)
            current_results = []

            for f in files:
                name = f.get_longname()
                if name in ['.', '..']:
                    continue

                full_path = f"{path}\\{name}" if path != "\\" else f"\\{name}"

                if self.is_whitelisted(full_path):
                    print(f"⏭️ [WHITELIST] {full_path}")
                    continue

                if f.is_directory():
                    try:
                        dir_results = self.scan_directory(share, full_path, use_cache)
                        if dir_results:
                            current_results.extend(dir_results)
                    except Exception as e:
                        print(f"⚠️ Erreur récursive sur {full_path}: {e}")
                else:
                    if not any(name.lower().endswith(p) for p in self.file_patterns):
                        continue
                    try:
                        file_results = self._scan_file(share, full_path, name)
                        if file_results:
                            current_results.extend(file_results)
                    except Exception as e:
                        print(f"⚠️ Erreur lors de l'analyse du fichier {full_path}: {e}")

            if current_results:
                self.cache[path_hash] = current_results
                self._save_cache()
            results.extend(current_results)

        except Exception as e:
            print(f"⚠️ Erreur lors du scan (chemin: {path}) : {e}")
            return []
        return results

#------------------------------------------------------------------------------------------------------------------------------
    def _scan_file(self, share, full_path, name):
        results = []
        if self.is_whitelisted(full_path):
            print(f"⏭️  Ignoré (fichier whitelisté): {full_path}")
            return []
        for pattern, category in self.sensitive_keywords:
            if pattern.search(name):
                results.append({
                    "path": f"{share}\\{full_path.lstrip('\\')}",
                    "type": "filename",
                    "keyword": self._clean_keyword(pattern.pattern),
                    "severity": self._get_severity(category),
                    "content": None
                })

        try:
            with tempfile.NamedTemporaryFile(delete=True) as tmp_file:
                self.smb.getFile(share, full_path.lstrip("\\"), tmp_file.write)
                tmp_file.seek(0)
                content = tmp_file.read().decode(errors='ignore')
                for pattern, category in self.sensitive_keywords:
                    for match in pattern.finditer(content):
                        snippet_start = max(0, match.start() - 20)
                        snippet_end = min(len(content), match.end() + 20)
                        snippet = content[snippet_start:snippet_end]
                        results.append({
                            "path": f"{share}\\{full_path.lstrip('\\')}",
                            "type": "content",
                            "keyword": self._clean_keyword(pattern.pattern),
                            "severity": self._get_severity(category),
                            "content": f"...{snippet}..."
                        })
        except Exception as e:
            print(f"⚠️ Erreur lecture {full_path}: {e}")
        return results

#------------------------------------------------------------------------------------------------------------------------------  
    def _clean_keyword(self, pattern_str):
        cleaned = pattern_str.replace(r'\b', '').replace('(', '').replace(')', '')
        cleaned = re.sub(r'[\^$.*+?[\]{}|]', '', cleaned)
        return cleaned

#------------------------------------------------------------------------------------------------------------------------------
