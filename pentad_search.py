import re
from impacket.smbconnection import SMBConnection
import tempfile  
import io

class SMBSearcher:
    def __init__(self, smb_connection):
        self.smb = smb_connection

    def search_by_name(self, share, path, name_regex, search_dirs=True):
        try:
            results = []
            pattern = re.compile(name_regex, re.IGNORECASE)
            files = self.smb.listPath(share, path + '\\*')
            
            for f in files:
                name = f.get_longname()
                if name in ['.', '..']:
                    continue
                
                full_path = f"{path}\\{name}" if path != "\\" else f"\\{name}"
                
                if f.is_directory():
                    if search_dirs and pattern.search(name):
                        results.append(f"{full_path}\\")  # Ajoute / pour marquer les dossiers
                    # Recherche récursive
                    results.extend(self.search_by_name(share, full_path, name_regex, search_dirs))
                elif pattern.search(name):
                    results.append(full_path)
            
            return results
        except Exception as e:
            print(f"[!] Search error: {str(e)}")
            return []

    def search_by_content(self, share, path, keyword, max_size=1024*1024, extensions=None):
        if extensions is None:
            extensions = ['.txt', '.xml', '.ini', '.conf', '.log']
            
        try:
            results = []
            files = self.smb.listPath(share, path + '\\*')
            
            for f in files:
                name = f.get_longname()
                if name in ['.', '..']:
                    continue
                
                full_path = f"{path}\\{name}" if path != "\\" else f"\\{name}"
                
                if f.is_directory():
                    results.extend(self.search_by_content(share, full_path, keyword, max_size, extensions))
                else:
                    if (f.get_filesize() > max_size or 
                        not any(name.lower().endswith(ext) for ext in extensions)):
                        continue
                        
                    try:
                        content = io.BytesIO()
                        self.smb.getFile(share, full_path.lstrip("\\"), content.write)
                        for encoding in ['utf-8', 'latin-1', 'utf-16']:
                            try:
                                decoded = content.getvalue().decode(encoding)
                                if keyword.lower() in decoded.lower():
                                    results.append(full_path)
                                    print(f"[+] Found '{keyword}' in: {full_path}")
                                break
                            except UnicodeDecodeError:
                                continue
                                
                    except Exception as file_error:
                        print(f"[!] Could not read {full_path} - {str(file_error)}")
                        continue
            
            return results
        except Exception as e:
            print(f"[!] Search error: {str(e)}")
            return []
