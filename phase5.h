#ifndef PHASE2_H
#define PHASE2_H

#include "bc_rsa.h"

void calcule_hashcode(Block* block, Transaction* tx, char hashRes[HASHLENGTH]);
BYTE* calcule_racine_merkle(Slist* transactions);
bool verification(Blockchain* bc, Transaction* tx, Slist* comptes);
bool bc_test_integrite(Blockchain* bc);
void minage(Blockchain* bc, Slist** transactions, Account* mineur, Slist* comptes);


Blockchain* bc_initialisation();
Block* create_block(BYTE previousHash[HASHLENGTH], Slist* transactions, int nbTx, BYTE merkleTree[HASHLENGTH], char* minerName, char* comment, long nonce);
void bc_ajouter_bloc(Blockchain* bc, Block* block);
void delete_block(Block* block);
void delete_blockchain(Blockchain* bc);
void affiche_blockchain(Blockchain* bc);

Transaction* nouvelle_transaction(char *adSender, char *adReceiver, long txAmount, char *typeTx, char *Key, char *Signature, char *comment);
void delete_transaction(Transaction* tx);
Account* nouveau_compte(char *nom, uint32_t solde);
void delete_compte(Account* account);


Slist* create_queue();
Slist* queue_push(Slist* queue, void* elt);
void* queue_top(Slist* queue);
void* queue_ieme(Slist* queue, int i);
Slist* queue_pop(Slist* queue);
bool queue_is_empty(Slist* queue);
int queue_size(Slist* queue);
void delete_queue(Slist** queue);






#endif