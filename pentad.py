import argparse
import sys
from pentad_shell import SMBInteractiveShell
from utils import print_banner

class CustomFormatter(argparse.RawTextHelpFormatter):
    pass

def main():
    print_banner()
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    required = parser.add_argument_group("Arguments requis")
    parser.add_argument("--dc-ip", "-ip", required=True, help="IP du contrôleur de domaine")
    parser.add_argument("--username", "-u", required=True, help="Nom d'utilisateur")
    parser.add_argument("--password", "-p", required=True, help="Mot de passe")
    parser.add_argument("--domain", "-d", required=False, default="", help="Domaine Active Directory (optionnel)")

    parser.add_argument("--function", "-f", required=True,
        choices=["shell"],
        help="Fonction à exécuter (shell)"
    )

    args = parser.parse_args()

    if args.function == "shell":
        shell = SMBInteractiveShell(args.dc_ip, args.username, args.password)
        shell.cmdloop()

if __name__ == "__main__":
    main()

