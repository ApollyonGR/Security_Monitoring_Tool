#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "helperFunctions.h"
#include "security_event.h"

int failedLoginAlert = 0;
char failedLoginAddress[MAX_IP_ADDRESS_LENGTH] = "";
int failedLoginAddressCount = 0;

int portScanAlert = 0;
char portScanAddress[MAX_IP_ADDRESS_LENGTH] = "";
int portScanAddressCount = 0;

int malwareAlert = 0;
int phishingAlert = 0;
int UnAuthAlert = 0;

// Expects pre-validated input, run loadEvents() first.
void displayEvent(int i, SecurityEvent events[])
{
    i -= 1; // Lowers number provided by one to account for 0th index
    printf("%d. %s\n"
           "   IP Address: %s\n"
           "   Username: %s\n"
           "   Severity: %d\n\n",
           i + 1, events[i].eventType, events[i].eventSource,
           events[i].accountName, events[i].severity);
}

void displayEvents(FILE *stream, SecurityEvent events[], int totalEvents)
{
    // Defining column headers
    const char *h1 = "ID";
    const char *h2 = "EVENT TYPE";
    const char *h3 = "IP ADDRESS";
    const char *h4 = "USERNAME";
    const char *h5 = "SEVERITY";

    // Defining column widths
    int w1 = 6;
    int w2 = 24;
    int w3 = 20;
    int w4 = 14;

    // Printing the header
    fprintf(stream, "\n%-*s%-*s%-*s%-*s%s\n",
           w1, h1, w2, h2, w3, h3, w4, h4, h5);

    // Printing a dashed line who's size changes dynamically
    int totalWidth = w1 + w2 + w3 + w4 + (int)strlen(h5);
    for (int i = 0; i < totalWidth; i++)
        fprintf(stream, "-");
    fprintf(stream, "\n");

    // Printing rows
    for (int i = 0; i < totalEvents; i++)
    {
        fprintf(stream, "%-*d%-*s%-*s%-*s%d\n",
               w1, events[i].id,
               w2, events[i].eventType,
               w3, events[i].eventSource,
               w4, events[i].accountName,
               events[i].severity);
    }
}

void displaySecurityAlerts(FILE *stream) {
    
    fprintf(stream, 
           "\n==================="
           "\n  Security Alerts  "
           "\n===================\n");
 
    if (failedLoginAlert == 1){ 
        fprintf(stream, 
               "\n**********************"
               "\n  Failed Login Alert  "
               "\n**********************"
               "\nProblem  IP Address: %s"
               "\nTotal Failed Logins: %d\n",
               failedLoginAddress, failedLoginAddressCount);
    }

    if (portScanAlert == 1) {
        fprintf(stream, 
               "\n*******************"
               "\n  Port Scan Alert  "
               "\n*******************"
               "\nProblem  IP Address: %s"
               "\nTotal Port Scans: %d\n",
               portScanAddress, portScanAddressCount);
    }
    
    // if (malwareAlert == 1) printf("\nMalware Alert");
    // if (phishingAlert == 1) printf("\nPhishing Alert");
    // if (UnAuthAlert == 1) printf("\nUnauthorized Access Alert\n");

}

int SearchMenu(void)
{
    printf("\n==============="
           "\n  Search Menu  "
           "\n===============\n");

    int choice;
    printf("\n1. Search by Event Type"
           "\n2. Search by Event Source"
           "\n3. Search by Event Severity"
           "\n4. Search by Account Name"
           "\n5. Main Menu\n");

    printf("\nPlease select option: ");
    scanf("%d", &choice);

    clearStdin();
    return choice;
}

int handleSearchMenu(SecurityEvent events[], int totalEvents) {
    char target[MAX_EVENT_LENGTH];
    while (1)
    {
        int searchMenuChoice = SearchMenu();
        switch (searchMenuChoice)
        {
        case 1:
            if (!pnp("\nPlease enter the event type you'd like to search, or q to quit: ", target, sizeof(target)))
                return 0; // if the user typed q, exit gracefully.
            printf("\n%d matches found!\n", searchByEventParameter(events, totalEvents, eventType, target));
            break;

        case 2:
            if (!pnp("\nPlease enter the IP address you'd like to search, or q to quit: ", target, sizeof(target)))
                return -1;
            printf("\n%d matches found!\n", searchByEventParameter(events, totalEvents, eventSource, target));
            break;

        case 3:
            if (!pnp("\nPlease enter the severity level you'd like to search, or q to quit: ", target, sizeof(target)))
                return -1;
            printf("\n%d matches found!\n", searchByEventParameter(events, totalEvents, severity, target));
            break;

        case 4:
            if (!pnp("\nPlease enter the account name you'd like to search, or q to quit: ", target, sizeof(target)))
                return -1;
            printf("\n%d matches found!\n", searchByEventParameter(events, totalEvents, accountName, target));
            break;

        case 5:
            printf("\nExiting...\n");
            return 5;

        default:
            printf("\nError: Please enter a valid choice\n");
            break;
        }
    }
}

int searchByEventParameter(SecurityEvent events[], int count, searchValue param, char target[])
{
    if (target == NULL)
    {
        printf("\nError: Invalid event type\n");
        return -1;
    }

    // New SecurityEvent array for clean display with displayEvents
    SecurityEvent matchingEvents[count];
    int matches = 0;
    int targetSeverity = 0;
    if (param == severity)
        targetSeverity = atoi(target); // ASCII to integer

    for (int i = 0; i < count; i++)
    {
        int matching = 0;
        if (param == severity) // If the search parameter is severity (int)
        {
            if (events[i].severity == targetSeverity) {
                matching = 1;
            }
        } else { // If the search parameter is any other event parameter (char)
            const char *buff = NULL;
            switch (param)
            {
            case eventType:
                buff = events[i].eventType;
                break;
            case eventSource:
                buff = events[i].eventSource;
                break;
            case accountName:
                buff = events[i].accountName;
                break;
            default:
                return -1;
            }

            if (buff && strcmp(buff, target) == 0)
            {
                matching = 1;
            }
        }
        
        // If matching, copy events[] event into matchingEvents[] event
        if (matching) {
            matchingEvents[matches].id = events[i].id;
            strcpy(matchingEvents[matches].eventType, events[i].eventType);
            strcpy(matchingEvents[matches].eventSource, events[i].eventSource);
            strcpy(matchingEvents[matches].accountName, events[i].accountName);
            matchingEvents[matches].severity = events[i].severity;
            matches++;
        }
    }
    if (matches != 0) displayEvents(stdout, matchingEvents, matches);
    return matches;
}
