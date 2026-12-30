# Mini-SOC Linux

Projet réalisé en binôme par **Hamza El Amri** et **Aymane Mobarek Armel**.

Laboratoire de supervision et de détection d’incidents sur Linux. Un agent Wazuh collecte les événements d’un poste Ubuntu, le gestionnaire applique des règles de détection et de corrélation, puis un script Python enrichit certaines alertes à l’aide d’indicateurs de compromission publics. Le tableau de bord Wazuh permet de suivre les résultats.

```mermaid
flowchart LR
    A[Ubuntu et Auditd] --> B[Agent Wazuh]
    B --> C[Gestionnaire Wazuh]
    C -->|Alertes sélectionnées| D[Enrichissement CTI en Python]
    E[Indicateurs publics CIRCL] --> D
    D --> C
    C --> F[Tableau de bord Wazuh]
```

## Fichiers

- [`soc_rules.xml`](soc_rules.xml) — règles Wazuh de détection et de corrélation. Certaines alertes sont associées à des techniques MITRE ATT&CK pour faciliter leur analyse.
- [`endpoint-collection.xml`](endpoint-collection.xml) — exemple de collecte de journaux synthétiques au format JSON sur le poste supervisé.
- [`cti.py`](cti.py) — mise à jour du cache d’indicateurs publics et comparaison avec les champs des alertes sélectionnées.
- [`manager-integration.xml`](manager-integration.xml) et [`custom-soc-cti`](custom-soc-cti) — liaison entre les alertes Wazuh et le script d’enrichissement.
- [`soc-cti.service`](soc-cti.service) et [`soc-cti.timer`](soc-cti.timer) — mise à jour périodique du cache avec systemd.

## Mise en place

1. Préparer deux machines virtuelles sur un réseau de laboratoire. Installer le gestionnaire Wazuh et son tableau de bord sur la première, puis Ubuntu, Auditd et l’agent Wazuh sur la seconde. Vérifier que l’agent remonte ses journaux.
2. Ajouter les fragments de collecte et les règles aux configurations de l’agent et du gestionnaire. Adapter le chemin du journal à l’environnement. Valider les règles avant de les activer et vérifier la présence d’événements dans le tableau de bord.
3. Placer `cti.py` à l’emplacement indiqué par l’unité ou adapter ce chemin. Configurer l’intégration Wazuh et le minuteur pour le cache. Le service de mise à jour utilise un flux public CIRCL et nécessite un accès sortant à ce flux.

## Périmètre

Les règles et l’enrichissement correspondent aux sources et aux scénarios du laboratoire. La qualification des alertes et les décisions de remédiation relèvent de l’analyste. Le dépôt réunit la chaîne défensive et ses configurations de référence. Un déploiement sur un autre environnement demande d’adapter la collecte et de vérifier chaque règle avec les journaux locaux.

## Sujet du projet et référence

Le [sujet de troisième année du cycle ingénieur à l’ENSA Fès](Projet_final_IM_SOC.pdf) couvre quatre volets : collecte et normalisation des journaux, corrélation dans un SIEM, enrichissement par la CTI et préparation de la réponse à incident. La réponse à incident reste du ressort de l’analyste dans notre laboratoire.

L’article d’Omar El Bouhsaini sur C3rb3rus a inspiré l’enchaînement entre collecte, détection et enrichissement des alertes. Notre réalisation applique cette démarche à un poste Ubuntu supervisé par Wazuh et Auditd, avec un enrichissement écrit en Python. [End-to-End SOC Automation: Wazuh, Suricata, Shuffle & TheHive](https://c3rb3rus.dev/posts/vregergerg/)
