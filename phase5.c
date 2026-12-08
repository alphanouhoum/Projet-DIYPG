#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <gmp.h>
#include "rsa_common_header.h"
#include "interpreter.h"
#include "phase2.h"
#include "phase1.h"
#include "sha256_utils.h"
#include "sha256.h"
#include "bc_rsa.h"

void calcule_hashcode(Block* block, Transaction* tx, char hashRes[HASHLENGTH]){
    if(block){
        // Concaténation des champs du bloc (transformé en chaîne de caractères) pour le calcul du hash
        char buffer[MAX_BUF];
        snprintf(buffer, sizeof(buffer), "%d\n%s\n%ld\n%d\n%s\n%s\n%s\n%ld", block->index, block->previousHash, block->timestamp, block->nbTx, block->merkleTree, block->minerName, block->comment, block->nonce);
        
        // Calcul du hash du bloc
        sha256ofString((BYTE*)buffer, hashRes); 
        return; 
    }
   else if(tx){
        // Concaténation des champs de la transaction (transformé en chaîne de caractères) pour le calcul du hash
        char buffer[MAX_BUF];
        snprintf(buffer, sizeof(buffer), "%ld\n%s\n%s\n%ld\n%s\n%s\n%s\n%s", tx->timestamp, tx->adSender, tx->adReceiver, tx->txAmount, tx->typeTx, tx->Key, tx->Signature, tx->comment);
        
        // Calcul du hash de la transaction
        sha256ofString((BYTE*)buffer, hashRes); 
        return; 
    }
    else{
        fprintf(stderr, "calcule_hashcode() : block et tx sont NULL\n");
        return;
    }
}

Block* create_block(BYTE previousHash[HASHLENGTH], Slist* transactions, int nbTx, BYTE merkleTree[HASHLENGTH], char* minerName, char* comment, long nonce){
    Block* block = malloc(sizeof(Block));
    if(block == NULL){
        perror("create_block() : Echec allocation mémoire bloc");
        return NULL;
    }
    block->index = 0;
    if(previousHash != NULL){
        memcpy(block->previousHash, previousHash, HASHLENGTH);
    } else {
        memset(block->previousHash, 0, HASHLENGTH);
    }
    block->timestamp = time(NULL);
    block->nbTx = nbTx;
    block->transactions = transactions;
    if(merkleTree != NULL){
        memcpy(block->merkleTree, merkleTree, HASHLENGTH);
    } else {
        memset(block->merkleTree, 0, HASHLENGTH);
    }
    memset(block->blockHash, 0, HASHLENGTH);
    if(minerName != NULL){
        snprintf(block->minerName, MAX_STRING, "%s", minerName);
    } else {
        memset(block->minerName, 0, MAX_STRING);
    }
    if(comment != NULL){
        snprintf(block->comment, MAX_STRING, "%s", comment);
    } else {
        memset(block->comment, 0, MAX_STRING);
    }
    block->nonce = nonce;
    
    return block;
}

Transaction* nouvelle_transaction(char *adSender, char *adReceiver, long txAmount, 
  char *typeTx, char *Key, char *Signature, char *comment) {
    Transaction* tx = calloc(1, sizeof(Transaction));
    if(tx == NULL){
      perror("nouvelle_transaction() : Echec allocation mémoire transaction");
      return NULL;
    }

    if(adSender != NULL){
      snprintf((char*)tx->adSender, HASHLENGTH, "%s", adSender);
    }

    if(adReceiver != NULL){
      snprintf((char*)tx->adReceiver, HASHLENGTH, "%s", adReceiver);
    }

    tx->txAmount = txAmount;

    if(typeTx != NULL){
      snprintf(tx->typeTx, MAX_STRING, "%s", typeTx);
    }

    if(Key != NULL){
      snprintf(tx->Key, MAX_STRING, "%s", Key);
    }

    if(Signature != NULL){
      snprintf(tx->Signature, MAX_STRING, "%s", Signature);
    }

    if(comment != NULL){
      snprintf(tx->comment, MAX_STRING, "%s", comment);
    }

    tx->timestamp = time(NULL);
    calcule_hashcode(NULL, tx, (char*)tx->txid);

    return tx;
}

Slist* create_queue() {
    return NULL;
}

Slist* queue_push(Slist* queue, void* elt) { // Transaction = "Tx"
    Slist* new = malloc(sizeof(Slist));
    if (new == NULL) {
        perror("queue_push() : Echec allocation mémoire pour le nouveau noeud");
        return queue;
    }
    new->info = (void*)(intptr_t)elt;
    new->next = NULL;

    if (queue == NULL) {
        return new;
    }

    Slist* current = queue;
    while (current->next != NULL) {
        current = current->next;
    }
    current->next = new;
    return queue;
}

void* queue_top(Slist* queue) {
    if (queue == NULL) {
        return NULL;
    }
    return queue->info;
}

void* queue_ieme(Slist* queue, int i) {
    if (queue == NULL || i < 0) {
        return NULL;
    }
    Slist* current = queue;
    int j = 0;
    while (current != NULL) {
        if (j == i) {
            return current->info;
        }
        current = current->next;
        j++;
    }
    return NULL;
}

Slist* queue_pop(Slist* queue) {
    if (queue == NULL) {
        return NULL;
    }
    Slist* next = queue->next;
    free(queue);
    return next;
}

bool queue_is_empty(Slist* queue) {
    return (queue == NULL || queue->info == NULL);
}

int queue_size(Slist* queue) {
    int size = 0;
    Slist* current = queue;
    while (current != NULL) {
      if (current->info != NULL) {
        size++;
      }
      current = current->next;
    }
    return size;
}

void delete_queue(Slist** queue) {
    if (queue == NULL || *queue == NULL) {
        return;
    }
    Slist* current = *queue;
    while (current != NULL) {
        Slist* next = current->next;
        free(current);
        current = next;
    }
    *queue = NULL;
}

BYTE* calcule_racine_merkle(Slist* transactions){
    if(transactions == NULL || queue_is_empty(transactions)){
        fprintf(stderr, "calcule_racine_merkle() : transactions est NULL ou vide\n");
        return NULL;
    }

    BYTE *racine = malloc(HASHLENGTH);
    if(racine == NULL){
        perror("calcule_racine_merkle() : Echec allocation mémoire racine");
        return NULL;
    }

    if(queue_size(transactions) == 1){ // Cas terminal 
        Transaction* tx = (Transaction*) transactions->info;
        memcpy(racine, tx->txid, HASHLENGTH);
        return racine;
    }

    else if(queue_size(transactions) == 2){ // Cas terminal
        Transaction* tx1 = (Transaction*) transactions->info;
        Transaction* tx2 = (Transaction*) transactions->next->info;
        char concatene[HASHLENGTH*2 + 1];
        snprintf(concatene, sizeof(concatene), "%s\n%s", tx1->txid, tx2->txid);
        sha256ofString((BYTE*)concatene, (char*)racine);
        return racine;
    }

    // Récursivité pour calculer la racine de l'arbre de Merkle
    Slist* l = create_queue();
    Slist* current = transactions;
    while(current != NULL){
        Transaction* tx1 = (Transaction*) current->info;
        Transaction* tx2 = NULL;
        if(current->next != NULL){
            tx2 = (Transaction*) current->next->info;
        }
        char concatene[HASHLENGTH*2 + 1];
        if(tx2 != NULL){
            snprintf(concatene, sizeof(concatene), "%s\n%s", tx1->txid, tx2->txid);
            current = current->next->next;
        } else {
            snprintf(concatene, sizeof(concatene), "%s", tx1->txid);
            current = current->next;
        }
        BYTE *hash = malloc(HASHLENGTH);
        if(hash == NULL){
            perror("calcule_racine_merkle() : Echec allocation mémoire hash");
            free(racine);
            return NULL;
        }
        sha256ofString((BYTE*)concatene, (char*)hash);
        Transaction* newTx = malloc(sizeof(Transaction));
        if(newTx == NULL){
            perror("calcule_racine_merkle() : Echec allocation mémoire transaction");
            free(racine);
            free(hash);
            return NULL;
        }
        memcpy(newTx->txid, hash, HASHLENGTH);
        l = queue_push(l, newTx);
        free(hash);
    }
    return calcule_racine_merkle(l);
}

void bc_ajouter_bloc(Blockchain* bc, Block* block){
    if(bc == NULL || block == NULL){
        fprintf(stderr, "bc_ajouter_bloc() : NULL\n");
        return;
    }
    Slist* newElt = malloc(sizeof(Slist));
    if(newElt == NULL){
        perror("bc_ajouter_bloc() : Echec allocation mémoire nouveau noeud");
        return;
    }
    newElt->info = block;
    newElt->next = NULL;

    if(bc->blocklist == NULL){
        bc->blocklist = newElt;
    } else {
        Slist* current = bc->blocklist;
        while(current->next != NULL){
            current = current->next;
        }
        current->next = newElt;
    }

    block->index = bc->nbBlocks++;
}

Blockchain* bc_initialisation(){
    Blockchain* bc = malloc(sizeof(Blockchain)); // Creation de la blockchain
    if(bc == NULL){
        perror("bc_initialisation() : Echec allocation mémoire blockchain");
        return NULL;
    }
    bc->difficulty = DIFFICULTY;
    bc->nbBlocks = 1; // (Le bloc genesis)
    // bc->blocklist = malloc(sizeof(Slist)); // Création de la liste de blocs
    // if(bc->blocklist == NULL){ 
    //     perror("bc_initialisation() : Echec allocation mémoire blockchain");
    //     return NULL;
    // }

    // Block* genesis = malloc(sizeof(Block)); // Création du bloc genesis
    // if(genesis == NULL){
    //     perror("bc_initialisation() : Echec allocation mémoire genesis block");
    //     return NULL;
    // }
    // // Tous les champs du bloc genesis sont initialisés à 0 ou NULL

    Slist* genesisList = create_queue(); // Création de la liste de transactions du bloc genesis
    Transaction* genesisTx = nouvelle_transaction(NULL, NULL, 0, NULL, NULL, NULL, "Genesis"); // Création d'une transaction vide pour le bloc genesis
    genesisList = queue_push(genesisList, genesisTx); // Le bloc genesis contient une transaction vide
    genesisList->next = NULL;
    Block* genesis = create_block(NULL, genesisList, 1, calcule_racine_merkle(genesisList), "MineurGenesis", "Genesis", 0); // Initialisation du bloc genesis
    if(genesis == NULL){
        perror("bc_initialisation() : Echec création bloc genesis");
        return NULL;
    }
    memset(genesis->previousHash, '0', HASHLENGTH - 1);
    genesis->previousHash[HASHLENGTH - 1] = '\0';
    calcule_hashcode(genesis, NULL, (char*) genesis->blockHash); // Calcul du hash du bloc genesis
    

    // genesis->index = 0;
    // memset(genesis->previousHash, 0, sizeof(genesis->previousHash));
    // genesis->timestamp = time(NULL);
    // genesis->nbTx = 0;
    // genesis->transactions = NULL;
    // memset(genesis->merkleTree, 0, sizeof(genesis->merkleTree));
    // // memset(genesis->blockHash, 0, sizeof(genesis->blockHash));
    // calcule_hashcode(genesis, NULL, (char*) genesis->blockHash); // Calcul du hash du bloc genesis
    // memset(genesis->minerName, 0, sizeof(genesis->minerName));
    // memset(genesis->comment, 0, sizeof(genesis->comment));
    // genesis->nonce = 0;

    bc->blocklist = create_queue();
    bc->blocklist = queue_push(bc->blocklist, genesis);
    bc->blocklist->next = NULL;

    return bc;
}

void delete_transaction(Transaction* tx){
    free(tx);
}

void delete_block(Block* block){
    if(block->transactions != NULL){
        Slist* current = block->transactions;
        while(current != NULL){
            Transaction* tx = (Transaction*) current->info;
            delete_transaction(tx);
            Slist* next = current->next;
            free(current);
            current = next;
        }
    }
    free(block);
}

void delete_blockchain(Blockchain* bc){
    if(bc->blocklist != NULL){
        Slist* current = bc->blocklist;
        while(current != NULL){
            Block* block = (Block*) current->info;
            delete_block(block);
            Slist* next = current->next;
            free(current);
            current = next;
        }
    }
    free(bc);
}

Account* nouveau_compte(char *nom, uint32_t solde){
    Account* account = malloc(sizeof(Account));
    if(account == NULL){
        perror("nouveau_compte() : Echec allocation mémoire account");
        return NULL;
    }
    snprintf(account->user, MAX_STRING, "%s", nom);
    account->solde = solde;
    return account;
}

void delete_compte(Account* account){
    free(account);
}

bool verification(Blockchain* bc, Transaction* tx, Slist* comptes){
    if(tx == NULL){
        fprintf(stderr, "verification() : Transaction NULL\n");
        return false;
    }
    
    // Verification des fonds du compte de l'expéditeur

    bool ok = false;
    for(int i = 0; i < queue_size(comptes); i++){
        Account* current = (Account*) queue_ieme(comptes, i);
        if(strcmp(current->user, (char*)tx->adSender) == 0){
            if(current->solde >= tx->txAmount){
                ok = true;
                current->solde -= tx->txAmount; // Débit du compte de l'expéditeur
            } else {
                fprintf(stderr, "verification() : Solde insuffisant %s\n", current->user);
                return false;
            }
        }
    }
    if(!ok){
        fprintf(stderr, "verification() : Compte introuvable %s\n", tx->adSender);
        return false;
    }

    // // Verification des attributs de la transaction
    // if(tx->txid == NULL || tx->timestamp == NULL || tx->adSender == NULL || tx->adReceiver == NULL || tx->txAmount <= 0 || tx->typeTx == NULL || tx->Key == NULL || tx->Signature == NULL){
    //     fprintf(stderr, "verification() : Attribut invalide\n");
    //     return false;
    // }

    // Verification doublon de la transaction dans la blockchain
    if(bc != NULL){
        for(int i = 0; i < bc->nbBlocks; i++){
            Block* currentBlock = (Block*) queue_ieme(bc->blocklist, i);
            for(int j = 0; j < queue_size(currentBlock->transactions); j++){
                Transaction* currentTx = (Transaction*) queue_ieme(currentBlock->transactions, j);
                if(strcmp((char*)currentTx->txid, (char*)tx->txid) == 0 || currentTx->timestamp == tx->timestamp){
                    fprintf(stderr, "verification() : Doublon de transaction\n");
                    return false;
                }
            }
        }
    }

    return true;
}

void minage(Blockchain* bc, Slist** transactions, Account* mineur, Slist* comptes){
    printf("Le minage est effectué par : %s, il a %d tokens\n", mineur->user, mineur->solde);
    int compteurTx = 0;
    int paiementMineur = 0;
    Slist* memoire = create_queue();
    while(compteurTx < MAXTX && !queue_is_empty(*transactions)){ // Récuperation en mémoire des hashcodes des transactions à miner
        compteurTx++;
        Transaction* tx = queue_top(*transactions);
        *transactions = queue_pop(*transactions);
        if(verification(bc, tx, comptes)){
            memoire = queue_push(memoire, tx);
            paiementMineur += tx->txAmount; // Paiement du mineur pour chaque transaction minée
            printf("Transaction %d : %s -> %s, Montant : %ld, Type : %s\n", compteurTx, tx->adSender, tx->adReceiver, tx->txAmount, tx->typeTx);
        }
        else{
            printf("Transaction %d : %s -> %s, Montant : %ld, Type : %s, Invalide\n", compteurTx, tx->adSender, tx->adReceiver, tx->txAmount, tx->typeTx);
            delete_transaction(tx); // Elle n'est pas ajoutée à la liste des transactions à miner, on passe à la suivante
        }
        
    } 

    BYTE *racine = calcule_racine_merkle(memoire);
    if(racine == NULL){
        perror("minage() : Echec calcul racine Merkle");
        return;
    }
    Block* newBlock = create_block(((Block*)queue_ieme(bc->blocklist, bc->nbBlocks - 1))->blockHash, memoire, compteurTx, racine, mineur->user, "Bloc miné", 0);
    if(newBlock == NULL){
        perror("minage() : Echec création nouveau bloc");
        free(racine);
        return;
    }

    // Minage du bloc
    int difficulty = bc->difficulty;
    calcule_hashcode(newBlock, NULL, (char*) newBlock->blockHash);
    while(strncmp((char*)newBlock->blockHash, "00000000", difficulty) != 0){ // Compare les 'difficulty' premiers caractères du hash avec "00000000"
        newBlock->nonce++;
        calcule_hashcode(newBlock, NULL, (char*) newBlock->blockHash);
    }
    printf("Minage terminé.)\n");
    printf("Hash du bloc miné : %s\n", newBlock->blockHash);
    
    // Connection du bloc à la blockchain
    bc_ajouter_bloc(bc, newBlock);

    // Libération de la mémoire
    free(racine);
    // delete_queue(&memoire);

    // Paiement du mineur
    mineur->solde += paiementMineur; // Paiement du mineur pour le minage du bloc
}

bool bc_test_integrite(Blockchain* bc){
  if(bc == NULL){
      fprintf(stderr, "bc_test_integrite() : Blockchain NULL\n");
      return false;
  }

  Block* genesis = (Block*) queue_top(bc->blocklist);
  if(genesis == NULL){
    fprintf(stderr, "bc_test_integrite() : Genesis NULL\n");
    return false;
  }

  Slist* transactions = genesis->transactions;
  if(queue_size(transactions) != 1 || strcmp(((Transaction*)transactions->info)->comment, "Genesis") != 0){
    fprintf(stderr, "bc_test_integrite() : Genesis invalide\n");
    return false;
  }

  for(int i = 1; i < bc->nbBlocks; i++){
    Block* currentBlock = (Block*) queue_ieme(bc->blocklist, i);
    Block* previousBlock = (Block*) queue_ieme(bc->blocklist, i-1);
    if(strcmp((char*)currentBlock->previousHash, (char*)previousBlock->blockHash) != 0){
      fprintf(stderr, "bc_test_integrite() : Hash du bloc %d invalide\n", i);
      return false;
    }

    if(strcmp((char*)calcule_racine_merkle(currentBlock->transactions), (char*)currentBlock->merkleTree) != 0){
        fprintf(stderr, "bc_test_integrite() : MerkleTree du bloc %d invalide\n", i);
        return false;
    }
  }
  return true;
}

void affiche_blockchain(Blockchain* bc){
  printf("Affichage de la blockchain :\n");
  for(int i = 0; i < bc->nbBlocks; i++){
    Block* currentBlock = (Block*) queue_ieme(bc->blocklist, i);
    printf("Bloc %d :\nHash : %s\nPrevious Hash : %s\nRacine de Merkle : %s\nMineur : %s, Commentaire : %s, Nonce : %ld\nTimestamp : %ld\n\n", 
      currentBlock->index, currentBlock->blockHash, currentBlock->previousHash, currentBlock->merkleTree, currentBlock->minerName,
       currentBlock->comment, currentBlock->nonce, currentBlock->timestamp);
  }
}

// Account* rechercher_cle(Blockchain* bc, char* key, Slist* comptes){
//     for(int i = 0; i < bc->nbBlocks; i++){ // On parcours tous les blocs
//         Block* currentBlock = (Block*) queue_ieme(bc->blocklist, i);
//         Slist* transactions = currentBlock->transactions;
//         for(int j = 0; j < currentBlock->nbTx; i++){ // On parcours toutes les transactions du bloc
//             Transaction* currentTx = queue_ieme(transactions, j);
//             char *keyTx = (char *)currentTx->Key;
//             if(strcmp(key, keyTx) == 0){

//             }
                
//         }
//     }
// }

FILE *logfp;

int main(void){
  printf("Début test de la blockchain.\n");

  printf("Initialisation de la blockchain.\n");
  Blockchain* bc = bc_initialisation();
  
  printf("Contenu de la blockchain après initialisation :\n");
  printf("\nParcours de la blockchain initialisée:\n");
  affiche_blockchain(bc);
  

  printf("\nCréation des comptes utilisateurs.\n");
  Slist* comptes = create_queue();
  Account* user1 = nouveau_compte("user 1", 100);
  Account* user2 = nouveau_compte("user 2", 100);
  Account* user3 = nouveau_compte("user 3", 100);
  Account* inst = nouveau_compte("Institution", 1000);

  comptes = queue_push(comptes, user1);
  comptes = queue_push(comptes, user2);
  comptes = queue_push(comptes, user3);
  comptes = queue_push(comptes, inst);

  for(int i = 0; i < queue_size(comptes); i++){
    Account* current = (Account*) queue_ieme(comptes, i);
    printf("Compte %d : Nom : %s, Solde : %d\n", i, current->user, current->solde);
  }

  int input;
  int fin = 0;
  Slist* transactions = create_queue();
  Transaction* tx = NULL;

  printf("Début de la boucle de test.\n");
  srand(time(NULL));
  while(fin == 0){
    // Selection aléatoire d'un mineur parmi les utilisateurs sauf l'institution
    printf("\nSélection aléatoire d'un mineur parmi les utilisateurs.\n");
    int random = rand() % 3;
    
    Account* mineur;
    switch(random){
        case 0:
            mineur = user1;
            break;
        case 1:
            mineur = user2;
            break;
        case 2:
            mineur = user3;
            break;
        default:
            fprintf(stderr, "Erreur dans la sélection du mineur.\n");
            return EXIT_FAILURE;
    }

    // printf("Le mineur sélectionné est : %s, il a %d tokens\n", mineur->user, mineur->solde);
    affiche_blockchain(bc);
    printf("\nMenu : Taper 1 ou 2\n1) déclarer une clé.\n2) révoquer une clé.\n");
    scanf("%d", &input);
    while(input != 1 && input != 2){
        printf("Entrée invalide. Veuillez taper 1 ou 2.\n");
        scanf("%d", &input);
    }
    if(input == 1){
        printf("Vous avez choisi de déclarer une clé.\n");
        tx = nouvelle_transaction("user 1", "Institution", 10, "declaration", "key_test", "signature_test", NULL);
        
    } else if(input == 2){
        printf("Vous avez choisi de révoquer une clé.\n");
        tx = nouvelle_transaction("user 1", "Institution", 10, "revoquation", "key_test", "signature_test", NULL);
    }

    transactions = queue_push(transactions, tx);
    minage(bc, &transactions, mineur, comptes);
    if(bc_test_integrite(bc)){
        printf("La blockchain est intègre.\n");
    } else {
        printf("La blockchain est corrompue.\n");
    }

    printf("\nContinuer ?\n0) oui\n1) non)\n");
    scanf("%d", &fin);
    while(fin != 1 && fin != 0){
        printf("Entrée invalide. Veuillez taper 1 ou 0.\n");
        scanf("%d", &fin);
    }
  }

  // Liberation de la mémoire
  for (int i = 0; i < queue_size(comptes); i++) {
    delete_compte((Account*)queue_ieme(comptes, i));
  }
  delete_queue(&comptes);
  delete_blockchain(bc);
  printf("\nFin test de la blockchain.\n");

  return 0;
}