# Para executar este script, você precisa instalar a biblioteca scapy:
# pip install scapy

from scapy.all import rdpcap, DNS, DNSQR, IP
import datetime

def analisar_pcap_completo(caminho_arquivo, ip_suspeito, dominio_alvo):
    """
    Realiza uma análise completa de um arquivo .pcap:
    1. Fornece um resumo da captura.
    2. Procura por uma consulta DNS específica (alvo).
    3. Lista todas as consultas DNS feitas por um IP suspeito.

    Args:
        caminho_arquivo (str): O caminho para o arquivo .pcap.
        ip_suspeito (str): O endereço IP do ativo interno a ser investigado.
        dominio_alvo (str): O domínio DNS alvo a ser procurado como evidência principal.
    """
    print(f"[*] Analisando o arquivo: {caminho_arquivo}")

    try:
        # Carrega os pacotes do arquivo .pcap
        pacotes = rdpcap(caminho_arquivo)
    except FileNotFoundError:
        print(f"[!] Erro: Arquivo não encontrado em '{caminho_arquivo}'")
        return
    except Exception as e:
        print(f"[!] Erro ao ler o arquivo .pcap: {e}")
        return

    if not pacotes:
        print("[!] O arquivo .pcap está vazio ou não pôde ser lido.")
        return

    # Formata os timestamps para melhor legibilidade
    primeiro_pacote_ts = datetime.datetime.fromtimestamp(float(pacotes[0].time)).strftime('%Y-%m-%d %H:%M:%S')
    ultimo_pacote_ts = datetime.datetime.fromtimestamp(float(pacotes[-1].time)).strftime('%Y-%m-%d %H:%M:%S')

    print(f"\n--- Resumo da Captura ---")
    print(f"  - Período da captura: de {primeiro_pacote_ts} a {ultimo_pacote_ts} (UTC)")
    print(f"  - Total de pacotes: {len(pacotes)}")
    print("------------------------\n")

    evidencia_encontrada = False
    consultas_dns_suspeito = set()

    # Itera sobre cada pacote no arquivo
    for pacote in pacotes:
        # Verifica se o pacote tem as camadas IP, UDP e DNS
        if pacote.haslayer(DNS) and pacote.haslayer(IP) and pacote[DNS].qr == 0: # qr=0 significa que é uma consulta (query)
            # Verifica se a origem é o nosso IP suspeito
            if pacote[IP].src == ip_suspeito:
                if pacote[DNS].qd:  # Garante que há uma questão (query) no pacote DNS
                    dominio_consultado = pacote[DNS].qd.qname.decode('utf-8')
                    consultas_dns_suspeito.add(dominio_consultado)

                    # Ponto 1: Verifica se a consulta é a evidência principal que procuramos
                    if dominio_consultado.endswith(dominio_alvo + "."):
                        evidencia_encontrada = True
                        print("--- [!] EVIDÊNCIA-ALVO ENCONTRADA [!] ---")
                        print(f"  - Ativo: {ip_suspeito}")
                        print(f"  - Consulta para domínio suspeito: {dominio_consultado}")
                        print(f"  - Timestamp do Pacote: {datetime.datetime.fromtimestamp(float(pacote.time)).strftime('%Y-%m-%d %H:%M:%S')}")
                        print(f"  - Servidor DNS usado: {pacote[IP].dst}")
                        print("--------------------------------------------\n")

    if not evidencia_encontrada:
        print(f"[*] A evidência-alvo (consulta para *.{dominio_alvo}) não foi encontrada na captura.\n")

    # Ponto 2: Lista todas as consultas DNS feitas pelo IP suspeito
    print(f"--- Lista de todas as consultas DNS do IP {ip_suspeito} na captura ---")
    if consultas_dns_suspeito:
        for dominio in sorted(consultas_dns_suspeito):
            print(f"  - {dominio}")
    else:
        print("  - Nenhuma consulta DNS encontrada para este IP no período da captura.")

# --- Execução da Análise ---
# Substitua pelo caminho real do seu arquivo .pcap
caminho_do_pcap = "c:/Users/lrand/Desktop/lab-redes/arquivo_gerado.pcap"
ip_a_investigar = "192.168.1.50"
dominio_suspeito_alvo = "update.dyn-dns-free.com"

analisar_pcap_completo(caminho_do_pcap, ip_a_investigar, dominio_suspeito_alvo)
