package vecplan

func TypeNames() []string {
	return []string{
		"jndi", "rowset", "datasource", ".driver", "drivermanager", ".jdbc.",
		"java.lang.autocloseable", "java.lang.class", "transactionmanager", "usertransaction", "jta.",
		"rmi.", "rmiconnector", "corba", "iiop", "naming.", "referenceindirector", "referencemaker",
		"referenceable", "referencebean", "advisedsupport", "hotswappable", "targetsource",
		"invocationhandler", "aopproxy", "clientinterceptor", "serviceexporter", "remoting.",
		"functors", "transformer", "lazymap", "tiedmapentry", "beancomparator", "templatesimpl",
		"translet", "bcel", "xmldecoder", "processbuilder", "java.lang.runtime", "scriptengine",
		"groovy.runtime", "methodclosure", "convertedclosure", "bsh.", "beanshell",
		"mozilla.javascript", "rhino", "javassist", "bytebuddy", "aspectj.weaver",
		"storeablecachingmap", "diskfileitem", "deferredfileoutputstream", "c3p0", "mchange.v2",
		"hikari", "druid.pool.", "druiddatasource", "druidxadatasource", "druidabstractdatasource",
		"ibatis.datasource", "commons.dbcp", "catalina.realm", "catalina.users", "userdatabase",
		"shiro.realm", "logback.classic.sift", "logback.core.db", "commons.configuration", "xalan.",
		"unixprintservice", "nashorn.", "nativestring", "cipherinputstream",
		"xmlmessage$xmldatasource", "java.net.inet", "java.net.url", "classloader", " filewriter",
		"fileoutputstream",
	}
}
func EndpointNames() []string {
	return []string{
		"ldap://", "ldaps://", "rmi://", "iiop://", "corbaname:", "jdbc:", "$$bcel$$",
		"java.naming.provider.url", "java.naming.factory", "autodeserialize", "initsql",
		"runscript from", "shellexec",
	}
}
func EncodedClassNames() []string {
	return []string{
		"prototypeclonefactory", "invokertransformer", "instantiatefactory", "chainedtransformer",
		"constanttransformer", "templatesimpl", "annotationinvocationhandler", "jdbcrowsetimpl",
		"jtatransactionmanager", "commons.collections.functors", "commons.collections4.functors",
		"java.lang.processbuilder", "java.lang.runtime",
	}
}
