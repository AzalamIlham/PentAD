# PentAD

**PentAD** est un outil d’énumération Active Directory via **SMB**. 
Il permet d’automatiser l’extraction de partages, la récupération de mots de passe GPP, la recherche par expressions régulières, ainsi que l’analyse de fichiers sensibles.

---

## 🚀 Fonctionnalités

- 📂 Scan des partages SMB 
- 🔍 Recherche par expressions régulières dans **SYSVOL** 
- 💻 Shell interactif SMB 
- 🛡️ Scan des fichiers sensibles 
- 📑 Export des résultats en PDF 

---

## 📦 Installation & Utilisation rapide

```bash
# 1. Créer un environnement virtuel
python3 -m venv venv

# 2. Activer l’environnement virtuel
source venv/bin/activate

# 3. Installer les dépendances
pip install -r requirements.txt

# 4. Lancer PentAD avec la fonction shell
python main.py --dc-ip 10.0.0.1 --username user --password pass --function shell

