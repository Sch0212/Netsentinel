**Rapport d’analyse sécurité – Projet NetSentinel**

**Étudiant :** Sacha Paris-Tan, Martin Desbans – Projet Java Cybersécurité B1 – Outil d’analyse de logs et détecteur d’intrusion

# Introduction
Dans le cadre de ce projet, j’ai développé NetSentinel, une application Java capable d’analyser des logs web au format Apache Combined Log afin d’identifier plusieurs types de comportements suspects, notamment les tentatives de brute-force, les injections SQL, les scans de vulnérabilités et certaines formes de déni de service.

L’outil repose sur un parsing par expressions régulières, une indexation des événements par adresse IP et par horodatage, puis sur plusieurs détecteurs spécialisés qui produisent des alertes et un rapport de sécurité automatisé.

Même si l’application répond aux objectifs techniques du sujet, elle présente encore certaines limites qu’un attaquant pourrait exploiter, ce qui justifie une analyse critique de son niveau de robustesse.

# Limites
La première limite de NetSentinel est qu’il repose principalement sur des règles statiques, par exemple des patterns précis dans les URL, des User-Agents connus ou des seuils fixes de requêtes sur une période donnée.

Cette approche est efficace pour détecter des attaques visibles dans le fichier piégé fourni par le projet, mais elle devient moins fiable si un attaquant modifie légèrement son comportement pour rester juste en dessous des seuils ou masquer ses signatures.

Une autre faiblesse vient du fait que l’outil lit un fichier de logs puis l’analyse a posteriori, ce qui est adapté au sujet, mais moins efficace qu’un système temps réel dans un contexte SOC plus avancé.

# Contournements
Un attaquant pourrait contourner le détecteur de scan en remplaçant son User-Agent par une valeur classique de navigateur au lieu d’utiliser des signatures évidentes comme sqlmap, nikto, nmap, dirbuster ou gobuster.

De la même manière, le détecteur de brute-force peut être évité si les tentatives sont espacées dans le temps ou réparties sur plusieurs adresses IP, car la détection repose sur un nombre de réponses 401 ou 403 observées depuis une même IP dans une fenêtre de cinq minutes.

Enfin, le détecteur d’injection SQL peut être contourné si les charges malveillantes sont obfusquées, encodées ou reformulées différemment, puisque la logique actuelle cherche surtout des patterns suspects dans les URL des requêtes.

# Améliorations
Une première amélioration serait d’ajouter une phase de normalisation des requêtes avant analyse, afin de mieux détecter les injections SQL obfusquées ou encodées et de réduire les possibilités de contournement.

Une deuxième amélioration consisterait à rendre les seuils de détection entièrement configurables, puis à enrichir la corrélation entre alertes pour mieux distinguer une activité anormale isolée d’une attaque coordonnée déclenchant plusieurs détecteurs.

Enfin, l’outil pourrait évoluer vers une analyse plus proche du temps réel, avec une meilleure gestion des faux positifs via la whitelist, un reporting plus riche et une intégration plus poussée des contre-mesures comme les règles de blocage pour les IP classées HIGH ou CRITICAL.

Tu peux aussi mettre cette version un peu plus personnelle en conclusion de ton document : « Ce projet m’a permis de comprendre qu’un IDS basé sur des signatures est utile pour détecter des attaques connues, mais qu’il reste limité face à des attaquants capables d’adapter leur comportement. Il montre aussi l’importance de la corrélation, du whitelisting et de l’analyse critique dans une démarche de cybersécurité défensive. »