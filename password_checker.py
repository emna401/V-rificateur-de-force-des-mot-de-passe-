import tkinter as tk
from tkinter import ttk, messagebox
import re
import hashlib
import math
import requests
from datetime import timedelta

class PasswordStrengthChecker:
    def __init__(self):
        self.min_length = 8
        self.common_passwords = self.load_common_passwords()
    
    def load_common_passwords(self):
        # Liste de mots de passe courants (en pratique, charger depuis un fichier)
        return {
            "password", "123456", "123456789", "qwerty", "abc123", 
            "password1", "admin", "letmein", "welcome", "monkey"
        }
    
    def check_strength(self, password):
        if not password:
            return "Vide", ["Veuillez entrer un mot de passe"], 0
        
        score = 0
        feedback = []
        
        # Vérifier la longueur
        length = len(password)
        if length >= 12:
            score += 2
        elif length >= 8:
            score += 1
            feedback.append("Pour plus de sécurité, utilisez au moins 12 caractères")
        else:
            feedback.append(f"Le mot de passe doit contenir au moins {self.min_length} caractères")
        
        # Vérifier les majuscules
        if re.search(r'[A-Z]', password):
            score += 1
        else:
            feedback.append("Ajoutez des lettres majuscules (A-Z)")
        
        # Vérifier les minuscules
        if re.search(r'[a-z]', password):
            score += 1
        else:
            feedback.append("Ajoutez des lettres minuscules (a-z)")
        
        # Vérifier les chiffres
        if re.search(r'[0-9]', password):
            score += 1
        else:
            feedback.append("Ajoutez des chiffres (0-9)")
        
        # Vérifier les caractères spéciaux
        if re.search(r'[^A-Za-z0-9]', password):
            score += 1
        else:
            feedback.append("Ajoutez des caractères spéciaux (!@#$%^&*)")
        
        # Vérifier si c'est un mot de passe commun
        if password.lower() in self.common_passwords:
            score = 0
            feedback.append("Ce mot de passe est trop commun et facile à deviner")
        
        # Vérifier les motifs simples
        if self.has_simple_patterns(password):
            score = max(0, score - 1)
            feedback.append("Évitez les séquences simples (123, abc, etc.)")
        
        # Déterminer le niveau de force
        if score <= 2:
            strength = "Faible"
            color = "red"
        elif score <= 4:
            strength = "Moyen"
            color = "orange"
        else:
            strength = "Fort"
            color = "green"
        
        return strength, feedback, color
    
    def has_simple_patterns(self, password):
        # Détecter les séquences simples
        patterns = [
            r'123', r'abc', r'qwe', r'asd', r'xyz', r'000', r'111', r'222'
        ]
        lower_pwd = password.lower()
        return any(re.search(pattern, lower_pwd) for pattern in patterns)
    
    def calculate_entropy(self, password):
        if not password:
            return 0
            
        charset_size = 0
        if re.search(r'[a-z]', password): charset_size += 26
        if re.search(r'[A-Z]', password): charset_size += 26
        if re.search(r'[0-9]', password): charset_size += 10
        if re.search(r'[^A-Za-z0-9]', password): charset_size += 32
        
        if charset_size == 0:
            return 0
            
        entropy = len(password) * math.log2(charset_size)
        return entropy
    
    def estimate_crack_time(self, entropy):
        if entropy == 0:
            return "instantanément"
        
        # Hypothèse : 10^12 tentatives par seconde (attaque puissante)
        seconds = (2 ** entropy) / (10 ** 12)
        
        if seconds < 1:
            return "moins d'une seconde"
        elif seconds < 60:
            return f"{seconds:.2f} secondes"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.2f} minutes"
        elif seconds < 86400:
            hours = seconds / 3600
            return f"{hours:.2f} heures"
        elif seconds < 31536000:
            days = seconds / 86400
            return f"{days:.2f} jours"
        else:
            years = seconds / 31536000
            return f"{years:.2f} années"
    
    def check_hibp(self, password):
        """Vérifie si le mot de passe a été compromis via l'API HaveIBeenPwned"""
        try:
            # Hacher le mot de passe avec SHA-1
            sha1password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            prefix, suffix = sha1password[:5], sha1password[5:]
            
            # Appeler l'API HaveIBeenPwned
            response = requests.get(f'https://api.pwnedpasswords.com/range/{prefix}')
            
            # Vérifier si le hash complet est dans les résultats
            hashes = (line.split(':') for line in response.text.splitlines())
            for h, count in hashes:
                if h == suffix:
                    return int(count)
            return 0
        except:
            return -1  # Erreur de connexion

class PasswordCheckerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Vérificateur de Force des Mots de Passe")
        self.root.geometry("600x500")
        self.root.resizable(True, True)
        
        self.checker = PasswordStrengthChecker()
        
        self.create_widgets()
    
    def create_widgets(self):
        # Frame principal
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Titre
        title_label = ttk.Label(main_frame, text="Vérificateur de Force des Mots de Passe", 
                               font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Label et champ de mot de passe
        ttk.Label(main_frame, text="Entrez votre mot de passe:").grid(row=1, column=0, sticky=tk.W, pady=(0, 5))
        
        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(main_frame, textvariable=self.password_var, show="•", width=40)
        self.password_entry.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        self.password_entry.bind('<KeyRelease>', self.on_password_change)
        
        # Bouton de vérification
        self.check_button = ttk.Button(main_frame, text="Vérifier la force", command=self.check_password)
        self.check_button.grid(row=2, column=1, padx=(10, 0))
        
        # Indicateur de force
        self.strength_label = ttk.Label(main_frame, text="Force: Non évalué", font=("Arial", 12))
        self.strength_label.grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(10, 5))
        
        # Barre de progression pour la force
        self.progress = ttk.Progressbar(main_frame, orient='horizontal', length=400, mode='determinate')
        self.progress.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        # Frame pour les informations supplémentaires
        info_frame = ttk.LabelFrame(main_frame, text="Informations de sécurité", padding="10")
        info_frame.grid(row=5, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
        # Entropy et temps de crack
        self.entropy_label = ttk.Label(info_frame, text="Entropie: -")
        self.entropy_label.grid(row=0, column=0, sticky=tk.W)
        
        self.crack_time_label = ttk.Label(info_frame, text="Temps estimé pour cracker: -")
        self.crack_time_label.grid(row=1, column=0, sticky=tk.W)
        
        # Statut HIBP
        self.hibp_label = ttk.Label(info_frame, text="Statut HaveIBeenPwned: Non vérifié")
        self.hibp_label.grid(row=2, column=0, sticky=tk.W)
        
        # Zone de feedback
        self.feedback_text = tk.Text(main_frame, height=8, width=60, state=tk.DISABLED)
        self.feedback_text.grid(row=6, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
        # Barre de défilement
        scrollbar = ttk.Scrollbar(main_frame, orient=tk.VERTICAL, command=self.feedback_text.yview)
        scrollbar.grid(row=6, column=2, sticky=(tk.N, tk.S))
        self.feedback_text.configure(yscrollcommand=scrollbar.set)
        
        # Configuration des poids de la grille
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
    
    def on_password_change(self, event):
        # Vérification en temps réel
        self.check_password()
    
    def check_password(self):
        password = self.password_var.get()
        strength, feedback, color = self.checker.check_strength(password)
        
        # Mettre à jour l'affichage de la force
        self.strength_label.config(text=f"Force: {strength}", foreground=color)
        
        # Mettre à jour la barre de progression
        if strength == "Faible":
            self.progress['value'] = 33
            self.progress['style'] = 'red.Horizontal.TProgressbar'
        elif strength == "Moyen":
            self.progress['value'] = 66
            self.progress['style'] = 'orange.Horizontal.TProgressbar'
        else:
            self.progress['value'] = 100
            self.progress['style'] = 'green.Horizontal.TProgressbar'
        
        # Calculer et afficher l'entropie et le temps de crack
        entropy = self.checker.calculate_entropy(password)
        self.entropy_label.config(text=f"Entropie: {entropy:.2f} bits")
        
        crack_time = self.checker.estimate_crack_time(entropy)
        self.crack_time_label.config(text=f"Temps estimé pour cracker: {crack_time}")
        
        # Vérifier HIBP pour les mots de passe raisonnablement forts
        if strength != "Faible" and len(password) >= 8:
            self.hibp_label.config(text="Statut HaveIBeenPwned: Vérification en cours...")
            self.root.update()
            
            hibp_count = self.checker.check_hibp(password)
            if hibp_count == -1:
                self.hibp_label.config(text="Statut HaveIBeenPwned: Erreur de connexion")
            elif hibp_count > 0:
                self.hibp_label.config(text=f"⚠️ Mot de passe compromis! Trouvé dans {hibp_count} fuites de données!", foreground="red")
                feedback.insert(0, "ATTENTION: Ce mot de passe a été compromis dans des fuites de données!")
            else:
                self.hibp_label.config(text="✓ Mot de passe non trouvé dans les fuites de données connues", foreground="green")
        else:
            self.hibp_label.config(text="Statut HaveIBeenPwned: Vérification non nécessaire")
        
        # Afficher les feedbacks
        self.feedback_text.config(state=tk.NORMAL)
        self.feedback_text.delete(1.0, tk.END)
        
        if feedback:
            for item in feedback:
                self.feedback_text.insert(tk.END, f"• {item}\n")
        else:
            self.feedback_text.insert(tk.END, "✓ Votre mot de passe est sécurisé!\n")
            self.feedback_text.insert(tk.END, "✓ Il respecte tous les critères de sécurité recommandés")
        
        self.feedback_text.config(state=tk.DISABLED)

def main():
    root = tk.Tk()
    
    # Définir des styles pour la barre de progression
    style = ttk.Style()
    style.configure('green.Horizontal.TProgressbar', background='green')
    style.configure('orange.Horizontal.TProgressbar', background='orange')
    style.configure('red.Horizontal.TProgressbar', background='red')
    
    app = PasswordCheckerApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()