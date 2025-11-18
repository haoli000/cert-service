/*============LICENSE_START=======================================================
 * oom-certservice-client
 * ================================================================================
 * Copyright (C) 2020 Nokia. All rights reserved.
 * ================================================================================
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * ============LICENSE_END=========================================================
 */

package org.onap.oom.certservice.client.certification;

import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.COMMON_NAME;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.COUNTRY;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.LOCATION;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.ORGANIZATION;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.ORGANIZATION_UNIT;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.SIGN_ALGORITHM;
import static org.onap.oom.certservice.client.certification.EncryptionAlgorithmConstants.STATE;

import java.io.IOException;
import java.io.StringWriter;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.security.auth.x500.X500Principal;
import org.apache.commons.collections.CollectionUtils;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.onap.oom.certservice.client.certification.exception.CsrGenerationException;
import org.onap.oom.certservice.client.configuration.model.CsrConfiguration;
import org.onap.oom.certservice.client.configuration.model.San;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public class CsrFactory {

    private static final Logger LOGGER = LoggerFactory.getLogger(CsrFactory.class);
    private final CsrConfiguration configuration;


    public CsrFactory(CsrConfiguration configuration) {
        this.configuration = configuration;
    }


    public String createCsrInPem(KeyPair keyPair) throws CsrGenerationException {
        LOGGER.info("Creation of CSR has been started with following parameters: {}", configuration.toString());
        String csrParameters = getMandatoryParameters().append(getOptionalParameters()).toString();
        X500Principal subject = new X500Principal(csrParameters);
        PKCS10CertificationRequest request = createPkcs10Csr(subject, keyPair);

        LOGGER.info("Creation of CSR has been completed successfully");
        return convertPkcs10CsrToPem(request);
    }

    private StringBuilder getMandatoryParameters() {
        return new StringBuilder(String.format("%s=%s, %s=%s, %s=%s, %s=%s",
            COMMON_NAME, configuration.getCommonName(),
            COUNTRY, configuration.getCountry(),
            STATE, configuration.getState(),
            ORGANIZATION, configuration.getOrganization()));
    }

    private String getOptionalParameters() {
        StringBuilder optionalParameters = new StringBuilder();
        Optional.ofNullable(configuration.getOrganizationUnit())
            .filter(CsrFactory::isParameterPresent)
            .map(unit -> optionalParameters.append(String.format(", %s=%s", ORGANIZATION_UNIT, unit)));
        Optional.ofNullable(configuration.getLocation())
            .filter(CsrFactory::isParameterPresent)
            .map(location -> optionalParameters.append(String.format(", %s=%s", LOCATION, location)));
        return optionalParameters.toString();
    }

    private PKCS10CertificationRequest createPkcs10Csr(X500Principal subject, KeyPair keyPair)
        throws CsrGenerationException {
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(subject,
            keyPair.getPublic());

        ExtensionsGenerator extGen = new ExtensionsGenerator();

        if (!CollectionUtils.isEmpty(configuration.getSans())) {
            generateSansExtension(extGen);
        }

        // Build NFTypes extension according to RFC 9310
        // NFTypes ::= SEQUENCE OF IA5String
        ASN1EncodableVector nfTypesVector = new ASN1EncodableVector();
        nfTypesVector.add(new DERIA5String("smsf"));
        nfTypesVector.add(new DERIA5String("amf"));

        DERSequence nfTypesSequence = new DERSequence(nfTypesVector);

        // Wrap in OCTET STRING as required by X.509
        Extension nfTypesExtension;
        try {
            nfTypesExtension = new Extension(
                    new ASN1ObjectIdentifier("1.3.6.1.5.5.7.1.34"),
                    false,
                    new DEROctetString(nfTypesSequence)
            );
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode NFTypes extension", e);
        }

        extGen.addExtension(nfTypesExtension);
        builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extGen.generate());

        PKCS10CertificationRequest csr = builder.build(getContentSigner(keyPair));
        // DEBUG: Print all attributes to verify NFTypes is included
        Attribute[] attributes = csr.getAttributes();
        System.out.println("=== CSR Attributes ===");
        for (Attribute attr : attributes) {
            System.out.println("Attribute OID: " + attr.getAttrType());
            ASN1Set values = attr.getAttrValues();
            for (int i = 0; i < values.size(); i++) {
                System.out.println("  Value: " + values.getObjectAt(i));

                // If it's the extension request, decode and show extensions
                if (attr.getAttrType().equals(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
                    Extensions extensions = Extensions.getInstance(values.getObjectAt(i));
                    ASN1ObjectIdentifier[] oids = extensions.getExtensionOIDs();
                    System.out.println("  Extensions in request:");
                    for (ASN1ObjectIdentifier oid : oids) {
                        Extension ext = extensions.getExtension(oid);
                        System.out.println("    - OID: " + oid + ", Critical: " + ext.isCritical());
                    }
                }
            }
        }

        return csr;
    }

    private ContentSigner getContentSigner(KeyPair keyPair) throws CsrGenerationException {
        ContentSigner contentSigner;
        try {
            contentSigner = new JcaContentSignerBuilder(SIGN_ALGORITHM).build(keyPair.getPrivate());
        } catch (OperatorCreationException e) {
            LOGGER.error("Creation of PKCS10Csr failed, exception message: {}", e.getMessage());
            throw new CsrGenerationException(e);

        }
        return contentSigner;
    }

    private String convertPkcs10CsrToPem(PKCS10CertificationRequest request) throws CsrGenerationException {
        final StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            LOGGER.info("Conversion of CSR to PEM has been started");
            pemWriter.writeObject(request);
        } catch (IOException e) {
            LOGGER.error("Conversion to PEM failed, exception message: {}", e.getMessage());
            throw new CsrGenerationException(e);
        }
        return stringWriter.toString();
    }

    private void generateSansExtension(ExtensionsGenerator generator) throws CsrGenerationException {
        try {
            generator.addExtension(Extension.subjectAlternativeName, false, createGeneralNames());
        } catch (IOException e) {
            LOGGER.error("Generation of SANs parameter failed, exception message: {}", e.getMessage());
            throw new CsrGenerationException(e);
        }
    }

    private GeneralNames createGeneralNames() {
        List<San> sans = this.configuration.getSans();
        GeneralName[] generalNames = sans.stream()
            .map(san -> new GeneralName(san.getType(), san.getValue()))
            .collect(Collectors.toList())
            .toArray(GeneralName[]::new);
        return new GeneralNames(generalNames);
    }

    private static Boolean isParameterPresent(String parameter) {
        return parameter != null && !"".equals(parameter);
    }
}
