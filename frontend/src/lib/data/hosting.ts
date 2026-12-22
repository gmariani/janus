import { hostMatches } from './services';

/**
 * Places anyone can put a page or file, run by a company that takes reports
 * about what's hosted there. Phishing uses them because the domain looks
 * trustworthy and isn't on blocklists.
 */
export interface Host {
    name: string;
    suffixes: string[];
    forms: { label: string; url: string }[];
}

export const HOSTS: Host[] = [
    {
        name: 'Microsoft',
        suffixes: [
            // SharePoint, OneDrive, Forms, Sway
            'sharepoint.com',
            'onedrive.live.com',
            '1drv.ms',
            'forms.office.com',
            'forms.microsoft.com',
            'sway.office.com',
            'sway.cloud.microsoft',
            // Azure
            'azurewebsites.net',
            'azurestaticapps.net',
            'cloudapp.azure.com',
            'cloudapp.net',
            'core.windows.net',
            'azureedge.net',
            'azurefd.net',
            'trafficmanager.net',
        ],
        forms: [
            { label: 'Phishing report form', url: 'https://msrc.microsoft.com/report/abuse?ThreatType=URL&IncidentType=Phishing' },
            { label: 'Malware report form', url: 'https://msrc.microsoft.com/report/abuse?ThreatType=URL&IncidentType=Malware' },
        ],
    },
];

/** Who hosts the page at this host name, when it's somewhere that takes reports. */
export function hostedBy(host: string | null): Host | null {
    return HOSTS.find((h) => hostMatches(host, h.suffixes)) ?? null;
}
